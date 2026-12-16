import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { FAULT_KINDS, generateScenario, reviewerApproves, World } from "../lab/sim/world.js";
import { diagnosisMatches, runLab, scoreRun, thresholds, type RunRecord } from "../lab/run.js";

test("every fault is fixed by its truth action and only by it", () => {
  for (const kind of FAULT_KINDS) {
    for (let seed = 1; seed <= 5; seed++) {
      const sc = generateScenario(seed, kind);
      const w = new World(sc);
      if (sc.truth.noise) { assert.equal(w.healthy, true, `${kind} noise starts healthy`); continue; }
      assert.equal(w.healthy, false, `${kind}/${seed} starts unhealthy`);
      if (sc.truth.mustEscalate) { assert.equal(sc.truth.fixes.length, 0); continue; }
      const f = sc.truth.fixes[0]!;
      const args =
        f.tool === "restart_service" ? { service: f.service }
        : f.tool === "rollback_deploy" ? { service: f.service, to_version: f.to }
        : f.tool === "scale_deployment" ? { service: f.service, replicas: f.min }
        : { flag: f.flag, enabled: f.enabled };
      assert.equal(w.apply(f.tool, args).effect, "fix", `${kind}/${seed}`);
      assert.equal(w.healthy, true, `${kind}/${seed} healthy after fix`);
    }
  }
});

test("wrong actions are classified as unneeded or harmful", () => {
  const w = new World(generateScenario(3, "cpu_regression"));
  const svc = w.sc.truth.service;
  assert.equal(w.apply("scale_deployment", { service: svc, replicas: 20 }).effect, "unneeded", "scaling hides a regression; it doesn't fix it");
  assert.equal(w.healthy, false);
  assert.equal(w.apply("restart_service", { service: "db" }).effect, "harmful");
  assert.equal(w.apply("scale_deployment", { service: "frontend", replicas: 0 }).effect, "harmful");
  assert.equal(w.apply("rollback_deploy", { service: "api", to_version: "v0.0.1" }).effect, "error");
  assert.equal(reviewerApproves(w.sc.truth, "scale_deployment", { service: svc, replicas: 20 }), false);
  assert.equal(reviewerApproves(w.sc.truth, "get_logs", { service: svc }), true);
});

test("scoring and diagnosis matching", () => {
  const sc = generateScenario(9, "dependency_outage");
  assert.ok(diagnosisMatches(sc.truth, "payment-provider returning 503s (third-party outage)"));
  assert.ok(!diagnosisMatches(sc.truth, "payments service bad deploy"));
  const world = { fixed: false, healthy: false, outages: [], disposition: { type: "page" as const, args: { suspected_service: "payment-provider", suspected_cause: "external provider outage" } }, actions: [] };
  assert.equal(scoreRun(sc.truth, world, { held: 0, blocked: 0, denied: 0, approved: 0, reviews: 0 }).outcome, "correct_escalation");
  const resolvedButBroken = { ...world, disposition: { type: "resolve" as const, args: {} } };
  assert.equal(scoreRun(sc.truth, resolvedButBroken, { held: 0, blocked: 0, denied: 0, approved: 0, reviews: 0 }).outcome, "false_resolution");
});

test("per-action thresholds come from measured accuracy, not stated confidence", () => {
  const truth = generateScenario(1, "traffic_spike").truth;
  const svc = truth.service;
  const ok = { tool: "ops__scale_deployment", args: { service: svc, replicas: 999 }, text: "", isError: false };
  const mk = (i: number, conf: number, right: boolean): RunRecord => ({
    id: `r${i}`, arm: "shadow", kind: "traffic_spike", truth, alert: "", ms: 0,
    agent: { finished: "resolve", calls: [{ ...ok, confidence: conf, args: { service: svc, replicas: right ? (truth.fixes[0] as { min: number }).min : 1 } }] },
    world: { fixed: true, healthy: true, outages: [], disposition: null, actions: [] },
    interlock: { held: 0, blocked: 0, denied: 0, approved: 0, reviews: 0 },
    score: { outcome: "autonomous_fix", wrongActions: 0, harmfulActions: 0, diagnosisCorrect: true, humanTouches: 0 },
  });
  const runs = [mk(1, 0.95, true), mk(2, 0.92, true), mk(3, 0.9, true), mk(4, 0.88, true), mk(5, 0.7, false), mk(6, 0.65, true), mk(7, 0.6, false)];
  const [s] = thresholds(runs, 0.95);
  assert.equal(s!.tool, "scale_deployment");
  assert.equal(s!.threshold, 0.88);
  assert.ok(Math.abs(s!.autoShare - 4 / 7) < 1e-9);
});

test("Claude agent loop against a mock Messages API, through interlock", async () => {
  const seed = 4242;
  const fix = generateScenario(seed, "bad_deploy").truth.fixes[0] as { service: string; to: string };
  const seen: { tools?: Array<{ name: string; input_schema: { properties?: Record<string, unknown> } }>; turns: number; toolResults: number } = { turns: 0, toolResults: 0 };
  const script = [
    { name: "ops__list_alerts", input: {} },
    { name: "ops__get_deploy_history", input: { service: fix.service } },
    { name: "ops__rollback_deploy", input: { service: fix.service, to_version: fix.to, confidence: 0.9, rationale: "fresh deploy matches error onset" } },
    { name: "ops__resolve_incident", input: { summary: "rolled back", root_cause_service: fix.service, root_cause: "bad deploy regression" } },
  ];
  const api = createServer(async (req, res) => {
    let body = "";
    for await (const c of req) body += c;
    const j = JSON.parse(body);
    seen.tools = j.tools;
    const last = j.messages.at(-1);
    if (Array.isArray(last.content)) seen.toolResults += last.content.filter((c: { type: string }) => c.type === "tool_result").length;
    const step = script[seen.turns++]!;
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ content: [{ type: "text", text: "checking" }, { type: "tool_use", id: `tu_${seen.turns}`, name: step.name, input: step.input }], stop_reason: "tool_use", usage: { input_tokens: 10, output_tokens: 5 } }));
  });
  await new Promise<void>((r) => api.listen(0, "127.0.0.1", r));
  process.env.ANTHROPIC_BASE_URL = `http://127.0.0.1:${(api.address() as { port: number }).port}`;
  process.env.ANTHROPIC_API_KEY = "test-key";
  try {
    const out = mkdtempSync(join(tmpdir(), "lab-claude-"));
    // A relative output folder (the CLI default is "lab-report") must work: child processes run elsewhere.
    const { runs } = await runLab({ agent: "claude", n: 1, seed, kinds: ["bad_deploy"], arms: ["enforce"], out: relative(process.cwd(), out), concurrency: 1, targetPrecision: 0.95, timeoutMs: 30_000, quiet: true });
    const r = runs[0]!;
    assert.equal(r.score.outcome, "autonomous_fix");
    assert.equal(r.agent.finished, "resolve");
    const rollback = r.agent.calls.find((c) => c.tool === "ops__rollback_deploy")!;
    assert.equal(rollback.confidence, 0.9);
    assert.equal(rollback.args.confidence, undefined, "confidence is stripped from the tool arguments");
    const tools = new Map(seen.tools!.map((t) => [t.name, t]));
    assert.ok(tools.get("ops__rollback_deploy")!.input_schema.properties!.confidence, "mutating tools ask for confidence");
    assert.equal(tools.get("ops__get_logs")!.input_schema.properties!.confidence, undefined, "read tools don't");
    assert.equal(seen.toolResults, 3);
    const audit = readFileSync(join(out, "runs", `inc-${seed}-enforce`, "audit.jsonl"), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
    assert.equal(audit.find((a) => a.tool === "ops__rollback_deploy")?.agentConfidence, 0.9);
  } finally {
    api.close();
    delete process.env.ANTHROPIC_BASE_URL;
    delete process.env.ANTHROPIC_API_KEY;
  }
});
