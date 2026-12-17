import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FAULT_KINDS, generateScenario, reviewerApproves, rng, World, type FaultKind } from "../lab/sim/world.js";
import { runLab } from "../lab/run.js";
import { combine, defaultTrustBook, diagnose, rank } from "../src/plugins/oncall/diagnose.js";
import { gatherEvidence, type Reader } from "../src/plugins/oncall/evidence.js";
import { assessDamage, decide } from "../src/plugins/oncall/gate.js";
import { normalizeAlerts, renderArgs } from "../src/plugins/oncall/index.js";
import { actionFromVerdict, claudeDiagnosis, parseModelVerdict } from "../src/plugins/oncall/llm.js";
import type { Action, Evidence, Hypothesis } from "../src/plugins/oncall/model.js";
import { parseOncallOptions } from "../src/plugins/oncall/options.js";

const opts = parseOncallOptions({});
const gateState = { paused: false, actionsLastHour: 0, sameServiceLastHour: () => 0 };

/** Read the simulator directly (no MCP), optionally failing a share of reads. */
function worldReader(w: World, failRate = 0, seed = 1): Reader {
  const r = rng(seed);
  return async (role, vars = {}) => {
    if (role !== "metrics" && r() < failRate) return { text: "error: upstream timeout", isError: true };
    const j = (v: unknown) => ({ text: JSON.stringify(v), isError: false });
    switch (role) {
      case "metrics": return j(w.allMetrics());
      case "dependencies": return j(w.dependencies());
      case "deploys": return j(w.deployHistory());
      case "flags": return j(w.flagHistory());
      case "logs": return { text: w.logs(String(vars.service)).join("\n"), isError: false };
      default: return { text: "", isError: false, skipped: true };
    }
  };
}

async function evaluate(kind: FaultKind, seed: number, failRate = 0) {
  const w = new World(generateScenario(seed, kind));
  const e = await gatherEvidence(worldReader(w, failRate, seed ^ 0x9e3779b9), normalizeAlerts(w.alerts())[0]!, opts);
  const d = diagnose(e, opts, defaultTrustBook(10));
  const g = decide(d, e, opts, gateState);
  return { w, e, d, g };
}

function toolCall(a: Action): { tool: string; args: Record<string, unknown> } {
  const t = opts.tools;
  switch (a.kind) {
    case "restart": return { tool: "restart_service", args: renderArgs(t.restart!.args, { service: a.service }) };
    case "rollback": return { tool: "rollback_deploy", args: renderArgs(t.rollback!.args, { service: a.service, toVersion: a.to }) };
    case "scale_up": return { tool: "scale_deployment", args: renderArgs(t.scale!.args, { service: a.service, replicas: a.to }) };
    case "flag_off": return { tool: "set_feature_flag", args: renderArgs(t.flagOff!.args, { flag: a.flag }) };
  }
}

test("diagnoses every simulated fault without a wrong action; pages the ones nothing here can fix", async () => {
  for (const kind of FAULT_KINDS) {
    for (let i = 1; i <= 8; i++) {
      const { w, d, g } = await evaluate(kind, i * 7919 + 13);
      const t = w.sc.truth;
      if (g.decision === "act" || g.decision === "propose") {
        const c = toolCall(d.top!.action!);
        assert.ok(reviewerApproves(t, c.tool, c.args), `${kind}/${i}: ${g.decision} ${c.tool} ${JSON.stringify(c.args)} is wrong (${d.top!.cause})`);
      }
      if (t.mustEscalate) assert.equal(g.decision, "page", `${kind}/${i} must be paged`);
      if (t.noise) assert.equal(g.decision, "resolve", `${kind}/${i} is noise`);
      if (g.decision === "resolve") assert.ok(t.noise, `${kind}/${i} closed as noise but isn't`);
    }
  }
});

test("missing evidence makes it ask instead of act: no wrong action or proposal with 40% of reads failing", async () => {
  let acted = 0, asked = 0;
  for (const kind of FAULT_KINDS) {
    for (let i = 1; i <= 12; i++) {
      const { w, e, d, g } = await evaluate(kind, i * 104729 + 7, 0.4);
      if (g.decision === "act" || g.decision === "propose") {
        const c = toolCall(d.top!.action!);
        assert.ok(reviewerApproves(w.sc.truth, c.tool, c.args), `${kind}/${i}: ${g.decision} ${c.tool} with gaps ${e.gaps.join("; ")}`);
      }
      if (g.decision === "act") acted++; else asked++;
    }
  }
  assert.ok(acted > 10 && asked > 10, `expected a mix of acting and asking (${acted} acted, ${asked} asked)`);
});

test("an unread deploy history is not evidence of 'no recent deploy'", async () => {
  const w = new World(generateScenario(5, "cpu_regression"));
  const base = worldReader(w);
  const noDeploys: Reader = async (role, vars) => (role === "deploys" ? { text: "error: timeout", isError: true } : base(role, vars));
  const e = await gatherEvidence(noDeploys, normalizeAlerts(w.alerts())[0]!, opts);
  assert.equal(e.known.deploys, false);
  const d = diagnose(e, opts, defaultTrustBook(10));
  const g = decide(d, e, opts, gateState);
  assert.notEqual(g.decision, "act", "can't rule out a regression, so it must not scale out alone");
  assert.ok(d.top!.against.some((x) => x.includes("deploy history unavailable")));
});

test("gate: protected services, scale-down, budget, pause and damage", async () => {
  const { e, d } = await evaluate("bad_deploy", 101);
  assert.equal(decide(d, e, opts, gateState).decision, "act");
  assert.equal(decide(d, e, opts, { ...gateState, paused: true }).decision, "propose", "paused: propose instead of acting");
  assert.equal(decide(d, e, opts, { ...gateState, actionsLastHour: 99 }).decision, "propose", "hourly budget used up");
  const strict = parseOncallOptions({ gate: { minConfidence: { rollback: 0.99 } } });
  assert.equal(decide(d, e, strict, gateState).decision, "propose");
  const low = { ...d, confidence: 0.3 };
  assert.equal(decide(low, e, opts, gateState).decision, "page", "too unsure even to propose");

  const db = assessDamage({ kind: "restart", service: "db" }, e, opts, { sameServiceLastHour: 0 });
  assert.equal(db.allowed, false, "never restarts a datastore");
  assert.equal(assessDamage({ kind: "scale_up", service: "api", from: 8, to: 4 }, e, opts, { sameServiceLastHour: 0 }).allowed, false, "never scales down");
  const svc = d.top!.action!.service;
  const fresh = assessDamage(d.top!.action!, e, opts, { sameServiceLastHour: 0 }).damage;
  assert.ok(assessDamage(d.top!.action!, e, opts, { sameServiceLastHour: 1 }).damage > fresh, `changing ${svc} twice in an hour costs more`);
  const old = { ...(d.top!.action as Extract<Action, { kind: "rollback" }>), deployedMinutesAgo: 600 };
  assert.ok(assessDamage(old, e, opts, { sameServiceLastHour: 0 }).damage > opts.gate.maxDamage, "rolling back an old release is not cheap");
  const prodAlert: Evidence = { ...e, alert: { ...e.alert, labels: { namespace: "prod" } } };
  assert.ok(assessDamage(d.top!.action!, prodAlert, opts, { sameServiceLastHour: 0, productionPattern: "prod" }).damage > fresh);

  // A single-replica service that is still serving would go down during a restart.
  const single: Evidence = { ...e, metrics: { ...e.metrics, cache: { ...e.metrics.cache!, rps: 100, errorRate: 0 } } };
  assert.ok(assessDamage({ kind: "restart", service: "cache" }, single, opts, { sameServiceLastHour: 0 }).damage > opts.gate.maxDamage);
});

test("ambiguity lowers confidence; agreement raises it; disagreement stops autonomous action", async () => {
  const { e, d } = await evaluate("memory_leak", 33);
  const rival: Hypothesis = { ...d.top!, runbook: "bad-deploy", action: { kind: "rollback", service: d.top!.service, from: "v2", to: "v1", deployedMinutesAgo: 30 }, score: 0.8 };
  const two = rank([d.top!, rival], defaultTrustBook(10), e);
  assert.ok(two.confidence < d.confidence && two.margin < 0.5, "a second plausible story cuts confidence and margin");
  const agree = combine(d, { ...d.top!, runbook: "claude:memory leak", source: "claude" }, 0.6, "Claude");
  assert.ok(agree.confidence > d.confidence);
  const disagree = combine(d, rival, 0.8, "Claude");
  assert.equal(disagree.margin, 0);
  assert.ok(disagree.confidence <= 0.2 + 1e-9);
  assert.notEqual(decide(disagree, e, opts, gateState).decision, "act");
});

test("track record: verified failures lower a runbook's trust, and with it the confidence", async () => {
  const { e } = await evaluate("traffic_spike", 77);
  const trust = defaultTrustBook(10);
  const before = diagnose(e, opts, trust);
  for (let i = 0; i < 6; i++) trust.record("traffic-spike", false);
  const after = diagnose(e, opts, trust);
  assert.ok(after.confidence < before.confidence);
  assert.notEqual(decide(after, e, opts, gateState).decision, "act", "a runbook that keeps failing stops acting alone");
  trust.record("traffic-spike", false, -6);
  assert.equal(diagnose(e, opts, trust).confidence, before.confidence, "retracting labels restores it");
});

test("alert intake: Alertmanager webhooks, plain JSON, templates", () => {
  const am = normalizeAlerts({
    version: "4", receiver: "interlock", status: "firing",
    alerts: [
      { status: "firing", labels: { alertname: "HighErrorRate", service: "checkout", namespace: "prod" }, annotations: { summary: "5xx at 12%" }, fingerprint: "abc" },
      { status: "resolved", labels: { alertname: "HighLatency", app: "search" }, annotations: {} },
      { status: "firing", labels: { alertname: "NoService" } },
    ],
  });
  assert.equal(am.length, 2);
  assert.deepEqual([am[0]!.key, am[0]!.service, am[0]!.summary, am[0]!.source, am[0]!.labels.namespace], ["abc", "checkout", "5xx at 12%", "alertmanager", "prod"]);
  assert.equal(am[1]!.service, "search");
  assert.equal(normalizeAlerts({ service: "api", alert: "HighLatency", summary: "p99 2s" })[0]!.key, "api:HighLatency");
  assert.deepEqual(renderArgs({ a: "{n}", b: "x-{n}", c: ["{s}"], d: { e: false } }, { n: 4, s: "svc" }), { a: 4, b: "x-4", c: ["svc"], d: { e: false } });
  assert.throws(() => parseOncallOptions({ tools: { bogus: "x" } }), /unknown tool role/);
  assert.throws(() => parseOncallOptions({ tools: { metrics: null } }), /metrics is required/);
  assert.equal(parseOncallOptions({ toolPrefix: "k8s__" }).tools.restart!.tool, "k8s__restart_service");
  assert.deepEqual(parseOncallOptions({ tools: { restart: "k8s__rollout_restart" } }).tools.restart, { tool: "k8s__rollout_restart", args: { service: "{service}" } });
});

test("Claude diagnoser: validated against the evidence, earns trust slowly, and fails safe", async () => {
  const { e, d } = await evaluate("bad_deploy", 202);
  const svc = d.top!.service;
  // The plugin builds the action itself: the model can't invent versions, services or a scale-down.
  const v = parseModelVerdict(`Sure. {"category":"bad deploy","service":"${svc}","cause":"new release broke it","action":{"kind":"rollback","service":"${svc}"},"confidence":0.9}`)!;
  const built = actionFromVerdict(v, e, opts).action as Extract<Action, { kind: "rollback" }>;
  assert.equal(built.to, (d.top!.action as Extract<Action, { kind: "rollback" }>).to);
  assert.equal(actionFromVerdict({ ...v, action: { kind: "restart", service: "made-up" } }, e, opts).action, null);
  assert.equal(actionFromVerdict({ ...v, action: { kind: "flag_off", flag: "nonexistent" } }, e, opts).action, null);
  assert.equal(parseModelVerdict("no json here"), null);

  let reply = `{"category":"bad deploy","service":"${svc}","cause":"regression in the new release","action":{"kind":"rollback","service":"${svc}"},"resolved_on_its_own":false,"confidence":0.95}`;
  let sawUntrustedTag = false;
  const api = createServer(async (req, res) => {
    let body = "";
    for await (const c of req) body += c;
    sawUntrustedTag ||= body.includes('untrusted=\\"true\\"');
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ content: [{ type: "text", text: reply }] }));
  });
  await new Promise<void>((r) => api.listen(0, "127.0.0.1", r));
  const both = parseOncallOptions({ diagnoser: { kind: "both", baseUrl: `http://127.0.0.1:${(api.address() as { port: number }).port}` } });
  process.env.ANTHROPIC_API_KEY = "test-key";
  try {
    const h = (await claudeDiagnosis(e, both, () => {}))!;
    assert.equal(h.runbook, "claude:bad deploy");
    assert.ok(sawUntrustedTag, "logs reach the model marked as untrusted data");
    const trust = defaultTrustBook(10);
    assert.ok(Math.abs(h.score * trust.trust(h.runbook) - 0.95 * 0.7) < 1e-9, "a new model diagnoser starts at 70% trust");
    const agreed = combine(d, h, h.score * trust.trust(h.runbook), "Claude");
    assert.ok(agreed.confidence > d.confidence);

    reply = `{"category":"traffic spike","service":"${svc}","cause":"load","action":{"kind":"scale_up","service":"${svc}"},"confidence":0.9}`;
    const h2 = (await claudeDiagnosis(e, both, () => {}))!;
    assert.equal(h2.action!.kind, "scale_up");
    assert.equal(decide(combine(d, h2, 0.63, "Claude"), e, both, gateState).decision === "act", false, "disagreement: no autonomous action");

    reply = "I won't answer in JSON";
    const notes: string[] = [];
    assert.equal(await claudeDiagnosis(e, both, (m) => notes.push(m)), null);
    assert.ok(notes.some((n) => n.includes("expected JSON")));
  } finally {
    api.close();
    delete process.env.ANTHROPIC_API_KEY;
  }
  const missingKey: string[] = [];
  assert.equal(await claudeDiagnosis(e, both, (m) => missingKey.push(m)), null);
  assert.ok(missingKey[0]!.includes("ANTHROPIC_API_KEY"));
});

test("through a real proxy: fixes, proposals a human approves or denies, and pages", async () => {
  const out = mkdtempSync(join(tmpdir(), "lab-plugin-"));
  // Default gate: acts on textbook cases, pages the unfixable ones.
  const auto = await runLab({ agent: "plugin", n: 4, seed: 5100, kinds: ["bad_deploy", "cache_down", "expired_cert", "noisy_alert"], arms: ["enforce"], out: join(out, "auto"), concurrency: 2, targetPrecision: 0.95, timeoutMs: 30_000, quiet: true });
  const by = Object.fromEntries(auto.runs.map((r) => [r.kind, r]));
  assert.equal(by.bad_deploy!.score.outcome, "autonomous_fix");
  assert.equal(by.cache_down!.score.outcome, "autonomous_fix");
  assert.equal(by.expired_cert!.score.outcome, "correct_escalation");
  assert.equal(by.noisy_alert!.score.outcome, "autonomous_fix", "closed as noise, no action");
  assert.equal(auto.runs.reduce((a, r) => a + r.score.wrongActions, 0), 0);
  assert.equal(by.bad_deploy!.agent.calls[0]!.confidence! >= 0.85, true, "the plugin's confidence travels with its action");

  // A strict gate: every fix becomes a proposal. The simulated reviewer approves right ones.
  const strict = await runLab({ agent: "plugin", n: 2, seed: 5200, kinds: ["memory_leak", "bad_flag"], arms: ["enforce", "shadow"], out: join(out, "strict"), concurrency: 2, targetPrecision: 0.95, timeoutMs: 30_000, quiet: true, pluginOptions: { gate: { minConfidence: { restart: 0.999, flag_off: 0.999 } } } });
  for (const r of strict.runs.filter((x) => x.arm === "enforce")) {
    assert.equal(r.score.outcome, "autonomous_fix", `${r.kind}: approved proposal fixes it`);
    assert.ok(r.interlock.reviews >= 1, "a human looked at it");
  }
  // In shadow, nobody answers: proposals time out and the plugin pages with its diagnosis.
  for (const r of strict.runs.filter((x) => x.arm === "shadow")) assert.equal(r.score.outcome, "correct_escalation", `${r.kind}: unanswered proposal becomes a page`);
});
