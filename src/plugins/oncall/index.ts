/**
 * On-call remediation: an agent that diagnoses alerts and fixes the ones it is sure about.
 *
 *   alert → investigate (read-only tools) → diagnose (runbooks, optionally Claude) → gate
 *     act      confident, clearly ahead of other explanations, and cheap to be wrong about
 *     propose  plausible but not all three: the fix waits for one-click human approval
 *     page     otherwise: a human gets the diagnosis, the evidence and why it didn't act
 *     resolve  the alert already recovered and nothing is unhealthy
 *   → verify the fix with fresh metrics → resolve, or page if it didn't work
 *   → learn: each verified outcome updates the runbook's track record, which scales its confidence
 *
 * Every call it makes, reads included, goes through interlock as its own principal. The plugin's
 * gate decides whether to try; interlock still decides whether the call runs.
 */
import { round, shortId } from "../../util/common.js";
import { definePlugin, type PanelData, type PluginCallResult, type PluginContext, type PluginInstance } from "../types.js";
import { combine, conclusionKey, defaultTrustBook, diagnose, rank, type TrustBook } from "./diagnose.js";
import { gatherEvidence, healthView, normalizeMetrics, type Reader } from "./evidence.js";
import { decide, describeAction } from "./gate.js";
import { claudeDiagnosis } from "./llm.js";
import type { Action, Alert, Diagnosis, Evidence, Incident, IncidentStatus } from "./model.js";
import { parseOncallOptions, type OncallOptions, type ToolRef, type ToolRole } from "./options.js";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const HOUR = 3_600_000;
const FINAL: IncidentStatus[] = ["resolved", "escalated", "dry_run"];

/** Fill "{name}" placeholders. A string that is exactly one placeholder keeps the value's type. */
export function renderArgs(template: Record<string, unknown>, vars: Record<string, unknown>): Record<string, unknown> {
  const fill = (v: unknown): unknown => {
    if (typeof v === "string") {
      const whole = /^\{(\w+)\}$/.exec(v);
      if (whole) return vars[whole[1]!];
      return v.replace(/\{(\w+)\}/g, (_, k: string) => (vars[k] === undefined ? "" : String(vars[k])));
    }
    if (Array.isArray(v)) return v.map(fill);
    if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, fill(x)]));
    return v;
  };
  return fill(template) as Record<string, unknown>;
}

const str = (v: unknown) => (typeof v === "string" ? v : undefined);

/** Accepts an Alertmanager webhook, `{alerts: [...]}`, a list, or one alert object. */
export function normalizeAlerts(body: unknown, source: Alert["source"] = "json"): Alert[] {
  const b = body as Record<string, unknown> | unknown[] | null | undefined;
  const list = Array.isArray(b) ? b : b && typeof b === "object" && Array.isArray((b as Record<string, unknown>).alerts) ? ((b as Record<string, unknown>).alerts as unknown[]) : b ? [b] : [];
  const am = !!b && !Array.isArray(b) && typeof b === "object" && ("receiver" in b || "groupKey" in b || "version" in b);
  const out: Alert[] = [];
  for (const raw of list) {
    if (!raw || typeof raw !== "object") continue;
    const a = raw as Record<string, unknown>;
    const labels = Object.fromEntries(Object.entries((a.labels ?? {}) as Record<string, unknown>).filter(([, v]) => typeof v === "string")) as Record<string, string>;
    const ann = (a.annotations ?? {}) as Record<string, unknown>;
    const service = str(a.service) ?? labels.service ?? labels.app ?? labels.job ?? labels.deployment ?? labels.container;
    if (!service) continue;
    const name = str(a.name) ?? str(a.alert) ?? str(a.alertname) ?? labels.alertname ?? "alert";
    out.push({
      key: str(a.fingerprint) ?? `${service}:${name}`,
      service, name,
      summary: str(a.summary) ?? str(ann.summary) ?? str(ann.description) ?? "",
      status: str(a.status) ?? "firing",
      labels,
      source: am || a.fingerprint ? "alertmanager" : source,
    });
  }
  return out;
}

export class Remediator implements PluginInstance {
  readonly incidents: Incident[] = [];
  readonly trust: TrustBook;
  paused = false;
  private readonly done = new Map<string, Promise<void>>();
  private actions: Array<{ at: number; service: string }> = [];
  private recentlyClosed = new Map<string, number>();
  private actLock: Promise<unknown> = Promise.resolve();
  private poller?: NodeJS.Timeout;
  private polling = false;

  constructor(private readonly ctx: PluginContext<OncallOptions>) {
    const o = ctx.options;
    this.trust = defaultTrustBook(o.trustPriorStrength);
    const saved = ctx.state.get<{ trust?: Record<string, { ok: number; bad: number }>; incidents?: Incident[]; paused?: boolean }>();
    this.trust.load(saved?.trust);
    this.incidents.push(...(saved?.incidents ?? []).filter((i) => FINAL.includes(i.status)));
    this.paused = !!saved?.paused;
  }

  private get o(): OncallOptions {
    return this.ctx.options;
  }

  // ---- lifecycle ----------------------------------------------------------------------

  start(): void {
    if (this.o.intake.poll && this.o.tools.alerts) {
      this.poller = setInterval(() => void this.poll(), this.o.intake.pollIntervalMs);
      this.poller.unref();
      void this.poll();
    }
    this.ctx.log.info(`ready${this.o.dryRun ? " (dry run: diagnoses only)" : ""}; diagnoser ${this.o.diagnoser.kind}${this.o.intake.poll ? `, polling ${this.o.tools.alerts?.tool}` : ""}`);
  }

  async stop(): Promise<void> {
    if (this.poller) clearInterval(this.poller);
    this.persist();
  }

  status(): string {
    const c = this.counts();
    return `${c.open} open, ${c.auto_resolved + c.approved_fix} fixed, ${c.escalated + c.fix_failed} escalated, ${c.resolved_noise} closed as noise${this.paused ? ", autonomous actions PAUSED" : ""}${this.o.dryRun ? ", dry run" : ""}`;
  }

  // ---- intake ---------------------------------------------------------------------------

  ingest(alerts: Alert[], now = Date.now()): { accepted: Incident[]; ignored: Array<{ key: string; reason: string }> } {
    const accepted: Incident[] = [];
    const ignored: Array<{ key: string; reason: string }> = [];
    for (const alert of alerts) {
      if (/^resolved/i.test(alert.status)) { ignored.push({ key: alert.key, reason: "alert is resolved" }); continue; }
      const open = this.incidents.find((i) => i.key === alert.key && !FINAL.includes(i.status));
      if (open) { ignored.push({ key: alert.key, reason: `already handling it as ${open.id}` }); continue; }
      const closed = this.recentlyClosed.get(alert.key);
      if (closed && now - closed < this.o.intake.dedupeWindowMs) { ignored.push({ key: alert.key, reason: "an incident for it closed moments ago" }); continue; }
      const id = shortId("inc_");
      const inc: Incident = { id, key: alert.key, alert, status: "queued", sessionId: `oncall:${id}`, openedAt: now, updatedAt: now, timeline: [{ t: now, msg: `alert: [${alert.name}] ${alert.summary}`.trim() }] };
      this.incidents.push(inc);
      while (this.incidents.length > this.o.maxIncidents) this.incidents.shift();
      this.done.set(id, this.process(inc));
      accepted.push(inc);
    }
    return { accepted, ignored };
  }

  /** Resolves when the incident reaches a final state (or the plugin gives up on it). */
  settled(id: string): Promise<void> {
    return this.done.get(id) ?? Promise.resolve();
  }

  private async poll(): Promise<void> {
    if (this.polling || !this.o.tools.alerts) return;
    this.polling = true;
    try {
      const ref = this.o.tools.alerts;
      const r = await this.ctx.callTool(ref.tool, renderArgs(ref.args, {}), { sessionId: "oncall:poll" });
      if (r.isError) return this.ctx.log.warn(`alert poll failed: ${r.text.split("\n")[0]}`);
      let body: unknown;
      try { body = JSON.parse(r.text); } catch { return this.ctx.log.warn("alert poll result wasn't JSON"); }
      this.ingest(normalizeAlerts(body, "poll"));
    } finally {
      this.polling = false;
    }
  }

  // ---- one incident ----------------------------------------------------------------------

  private set(inc: Incident, status: IncidentStatus, msg?: string): void {
    inc.status = status;
    inc.updatedAt = Date.now();
    if (msg) inc.timeline.push({ t: inc.updatedAt, msg });
  }

  private note(inc: Incident, msg: string): void {
    inc.timeline.push({ t: Date.now(), msg });
  }

  private reader(inc: Incident): Reader {
    return async (role: ToolRole, vars: Record<string, unknown> = {}) => {
      const ref = this.o.tools[role];
      if (!ref) return { text: "", isError: false, skipped: true };
      const r = await this.ctx.callTool(ref.tool, renderArgs(ref.args, vars), { sessionId: inc.sessionId });
      return { text: r.text, isError: r.isError || r.refused || r.pending };
    };
  }

  private async process(inc: Incident): Promise<void> {
    try {
      this.set(inc, "investigating", "investigating with read-only tools");
      const e = await gatherEvidence(this.reader(inc), inc.alert, this.o);
      this.note(inc, Object.keys(e.sick).length
        ? `unhealthy: ${Object.entries(e.sick).map(([s, r]) => `${s} (${r.join(", ")})`).join("; ")}; likely roots: ${e.roots.join(", ") || "none"}`
        : "every service is within its thresholds");
      const d = await this.diagnoseWith(inc, e);
      inc.diagnosis = d;
      this.note(inc, d.top ? `diagnosis: ${d.top.cause} (confidence ${d.confidence.toFixed(2)}, lead ${d.margin.toFixed(2)}, ${d.top.runbook})` : "no diagnosis");

      await this.withActLock(async () => {
        const gate = decide(d, e, this.o, {
          paused: this.paused,
          actionsLastHour: this.actionsSince(Date.now() - HOUR).length,
          sameServiceLastHour: (s) => this.actionsSince(Date.now() - HOUR).filter((a) => a.service === s).length,
          productionPattern: this.ctx.config.risk.args.productionPattern,
        });
        inc.gate = gate;
        this.note(inc, `decision: ${gate.decision} (${gate.why})`);
        this.ctx.audit("diagnosis", {
          incident: inc.id, alert: { service: inc.alert.service, name: inc.alert.name }, cause: d.top?.cause, runbook: d.top?.runbook,
          confidence: d.confidence, margin: d.margin, trust: d.trust, decision: gate.decision, damage: gate.damage, why: gate.why,
        });
        if (this.o.dryRun) return;
        if ((gate.decision === "act" || gate.decision === "propose") && d.top?.action) {
          // Counted now (inside the lock) so a concurrent incident sees it. Proposals count once approved.
          if (gate.decision === "act") this.actions.push({ at: Date.now(), service: d.top.action.service });
          inc.action = { kind: d.top.action.kind, tool: "", args: {}, confidence: d.confidence, requiredApproval: gate.decision === "propose" };
        }
      });

      if (this.o.dryRun) return this.close(inc, "dry_run", "dry_run", `dry run: would ${inc.gate!.decision}${d.top?.action ? ` (${describeAction(d.top.action)})` : ""}`);
      switch (inc.gate!.decision) {
        case "resolve": return await this.resolve(inc, "resolved_noise");
        case "page": return await this.page(inc, inc.gate!.why);
        case "act":
        case "propose": return await this.fix(inc, e, d, d.top!.action!, inc.gate!.decision === "propose");
      }
    } catch (err) {
      const msg = (err as Error).message;
      this.ctx.log.error(`${inc.id}: ${msg}`);
      if (!FINAL.includes(inc.status)) await this.page(inc, `the remediation plugin hit an error (${msg})`).catch(() => this.close(inc, "escalated", "escalated", "could not page"));
    }
  }

  private async diagnoseWith(inc: Incident, e: Evidence): Promise<Diagnosis> {
    const kind = this.o.diagnoser.kind;
    let d = diagnose(e, this.o, this.trust);
    if (kind === "runbooks") return d;
    const h = await claudeDiagnosis(e, this.o, (m) => this.note(inc, m));
    if (!h) return d;
    const c = round(h.score * this.trust.trust(h.runbook));
    if (kind === "claude") {
      d = rank([h], this.trust, e);
      d.notes.push(`Claude's stated confidence ${h.score.toFixed(2)} × its track record ${this.trust.trust(h.runbook).toFixed(2)}`);
      return d;
    }
    return combine(d, h, c, "Claude");
  }

  private withActLock<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.actLock.then(fn, fn);
    this.actLock = run.catch(() => undefined);
    return run;
  }

  private actionsSince(t: number) {
    this.actions = this.actions.filter((a) => a.at >= Date.now() - 2 * HOUR);
    return this.actions.filter((a) => a.at >= t);
  }

  private toolFor(a: Action): { role: ToolRole; ref: ToolRef | null; vars: Record<string, unknown> } {
    switch (a.kind) {
      case "restart": return { role: "restart", ref: this.o.tools.restart, vars: { service: a.service } };
      case "rollback": return { role: "rollback", ref: this.o.tools.rollback, vars: { service: a.service, toVersion: a.to, fromVersion: a.from } };
      case "scale_up": return { role: "scale", ref: this.o.tools.scale, vars: { service: a.service, replicas: a.to, from: a.from } };
      case "flag_off": return { role: "flagOff", ref: this.o.tools.flagOff, vars: { flag: a.flag, service: a.service } };
    }
  }

  private async fix(inc: Incident, e: Evidence, d: Diagnosis, action: Action, propose: boolean): Promise<void> {
    const { role, ref, vars } = this.toolFor(action);
    if (!ref) return this.page(inc, `no tool is configured for ${role}, so I can't ${describeAction(action)}`);
    const args = renderArgs(ref.args, vars);
    const opts = {
      sessionId: inc.sessionId,
      confidence: d.confidence,
      rationale: `${d.top!.cause} [${d.top!.runbook}, confidence ${d.confidence.toFixed(2)}]`.slice(0, 300),
      idempotencyKey: `${inc.id}:${conclusionKey(d.top!)}`,
      requireApproval: propose,
    };
    Object.assign(inc.action!, { tool: ref.tool, args });
    this.set(inc, propose ? "awaiting_approval" : "acting", propose ? `proposing for approval: ${describeAction(action)}` : `acting: ${describeAction(action)}`);
    let r = await this.ctx.callTool(ref.tool, args, opts);
    let approved = false;
    if (r.pending && r.approvalId) {
      inc.action!.approvalId = r.approvalId;
      inc.action!.result = "pending";
      this.set(inc, "awaiting_approval", propose ? `waiting for a human to approve (${r.approvalId})` : `interlock held it for a human (${r.approvalId}; risk ${r.risk ?? "?"}, confidence ${r.confidence ?? "?"})`);
      const a = await this.ctx.waitForApproval(r.approvalId, this.o.proposalTimeoutMs);
      if (a?.status !== "approved") {
        const denied = a?.status === "denied";
        inc.action!.result = denied ? "denied" : "expired";
        inc.action!.detail = a?.note;
        if (denied) this.learn(inc, false);
        return this.page(inc, denied
          ? `a reviewer denied ${describeAction(action)}${a?.note ? `: ${a.note}` : ""}`
          : `nobody approved ${describeAction(action)} within ${Math.round(this.o.proposalTimeoutMs / 60_000)} min`);
      }
      approved = true;
      if (propose) this.actions.push({ at: Date.now(), service: action.service });
      r = await this.ctx.callTool(ref.tool, args, opts); // the identical call, now approved: runs exactly once
    }
    if (r.pending) { inc.action!.result = "pending"; return this.page(inc, `${describeAction(action)} is still waiting for approval`); }
    if (r.refused) { inc.action!.result = "blocked"; inc.action!.detail = r.text.split("\n")[0]; return this.page(inc, `interlock refused ${describeAction(action)}: ${r.text.split("\n")[0]}`); }
    if (r.isError) { inc.action!.result = "error"; inc.action!.detail = r.text.split("\n")[0]; return this.page(inc, `${describeAction(action)} failed: ${r.text.split("\n")[0]}`); }
    inc.action!.result = approved ? "approved" : "executed";
    inc.action!.callId = r.callId;
    this.note(inc, `done: ${r.text.split("\n")[0]}`);
    await this.verify(inc, e, action, approved || propose);
  }

  private async verify(inc: Incident, e: Evidence, action: Action, humanApproved: boolean): Promise<void> {
    this.set(inc, "verifying", "checking that it worked");
    const watch = [...new Set([action.service, inc.alert.service, ...e.roots])];
    let still: string[] = [];
    for (let i = 0; i < this.o.verify.attempts; i++) {
      await sleep(i === 0 ? this.o.verify.delayMs : this.o.verify.intervalMs);
      const r = await this.reader(inc)("metrics");
      if (r.isError) { still = ["(metrics unavailable)"]; continue; }
      let metrics: Evidence["metrics"];
      try { metrics = normalizeMetrics(JSON.parse(r.text)); } catch { still = ["(metrics unreadable)"]; continue; }
      const { sick } = healthView(metrics, e.deps, this.o.health);
      still = watch.filter((s) => s in sick);
      inc.verification = { healthy: !still.length, checks: i + 1, stillSick: still };
      if (!still.length) {
        this.learn(inc, true);
        return this.resolve(inc, humanApproved ? "approved_fix" : "auto_resolved");
      }
    }
    inc.verification = { healthy: false, checks: this.o.verify.attempts, stillSick: still };
    this.learn(inc, false);
    inc.outcome = "fix_failed";
    return this.page(inc, `I ran ${describeAction(action)}, but ${still.join(", ")} ${still.length > 1 ? "are" : "is"} still unhealthy`);
  }

  /** Every hypothesis that reached the conclusion shares the label, and so does a second diagnoser that agreed. */
  private learn(inc: Incident, correct: boolean, weight = 1): void {
    const d = inc.diagnosis;
    if (!d?.top) return;
    const key = conclusionKey(d.top);
    const ids = new Set(d.hypotheses.filter((h) => conclusionKey(h) === key).map((h) => h.runbook));
    ids.delete("none");
    for (const id of ids) this.trust.record(id, correct, weight);
    this.ctx.audit("outcome", { incident: inc.id, correct, runbooks: [...ids] });
    this.persist();
  }

  private summary(inc: Incident, why: string): string {
    const d = inc.diagnosis;
    const top = d?.top;
    const parts = [
      `[${inc.alert.name}] ${inc.alert.service}: ${top ? top.cause : "no diagnosis"}${d ? ` (confidence ${d.confidence.toFixed(2)})` : ""}.`,
      `Not fixed automatically: ${why}.`,
      top?.action && inc.gate?.decision !== "act" ? `Suggested fix: ${describeAction(top.action)}.` : "",
      top?.for.length ? `Evidence: ${top.for.slice(0, 3).join("; ")}.` : "",
      `Incident ${inc.id}.`,
    ];
    return parts.filter(Boolean).join(" ").slice(0, 900);
  }

  private async page(inc: Incident, why: string): Promise<void> {
    const top = inc.diagnosis?.top;
    const summary = this.summary(inc, why);
    const ref = this.o.tools.page;
    if (ref) {
      const r: PluginCallResult = await this.ctx.callTool(ref.tool, renderArgs(ref.args, {
        summary, service: top?.service ?? inc.alert.service, cause: top ? `${top.category}: ${top.cause}` : why, incident: inc.id, alert: inc.alert.name,
      }), { sessionId: inc.sessionId, idempotencyKey: `${inc.id}:page` });
      if (r.isError) this.note(inc, `paging tool failed: ${r.text.split("\n")[0]}`);
    }
    this.notify(inc, summary);
    this.close(inc, "escalated", inc.outcome === "fix_failed" ? "fix_failed" : "escalated", `paged a human: ${why}`);
  }

  private async resolve(inc: Incident, outcome: "auto_resolved" | "approved_fix" | "resolved_noise"): Promise<void> {
    const top = inc.diagnosis?.top;
    const summary = outcome === "resolved_noise"
      ? `Closed without action: ${top?.cause ?? "transient"}.`
      : `${outcome === "approved_fix" ? "Fixed with approval" : "Fixed automatically"}: ${inc.action ? describeAction(this.actionOf(inc)!) : ""}. Root cause: ${top?.cause}. Metrics healthy after ${inc.verification?.checks ?? 0} check(s).`;
    const ref = this.o.tools.resolve;
    if (ref) {
      const r = await this.ctx.callTool(ref.tool, renderArgs(ref.args, { summary, service: top?.service ?? inc.alert.service, cause: top ? `${top.category}: ${top.cause}` : "transient", incident: inc.id }), { sessionId: inc.sessionId, idempotencyKey: `${inc.id}:resolve` });
      if (r.isError) this.note(inc, `resolve tool failed: ${r.text.split("\n")[0]}`);
    }
    this.close(inc, "resolved", outcome, summary);
  }

  private actionOf(inc: Incident): Action | null {
    return inc.diagnosis?.top?.action ?? null;
  }

  private close(inc: Incident, status: IncidentStatus, outcome: NonNullable<Incident["outcome"]>, msg: string): void {
    inc.outcome = outcome;
    inc.closedAt = Date.now();
    this.set(inc, status, msg);
    this.recentlyClosed.set(inc.key, inc.closedAt);
    this.ctx.audit("closed", { incident: inc.id, status, outcome, action: inc.action ? { tool: inc.action.tool, result: inc.action.result } : undefined });
    this.persist();
  }

  private notify(inc: Incident, summary: string): void {
    const hook = this.o.webhook;
    if (!hook?.url) return;
    const body = hook.format === "slack" ? { text: `:rotating_light: ${summary}` } : { type: "oncall.escalated", incident: inc.id, summary, alert: inc.alert, diagnosis: inc.diagnosis?.top };
    fetch(hook.url, { method: "POST", headers: { "content-type": "application/json", ...(hook.headers ?? {}) }, body: JSON.stringify(body) })
      .then((r) => { if (!r.ok) this.ctx.log.warn(`webhook HTTP ${r.status}`); })
      .catch((e: Error) => this.ctx.log.warn(`webhook failed: ${e.message}`));
  }

  setPaused(paused: boolean): void {
    this.paused = paused;
    this.ctx.audit(paused ? "paused" : "resumed", {});
    this.persist();
  }

  private persist(): void {
    const closed = this.incidents.filter((i) => FINAL.includes(i.status)).slice(-50);
    this.ctx.state.set({ trust: this.trust.snapshot(), incidents: closed, paused: this.paused });
  }

  // ---- after the fact ---------------------------------------------------------------------

  /** A human says whether the diagnosis was right. Teaches the runbook's track record. */
  feedback(id: string, correct: boolean, by = "admin", note?: string): Incident | null {
    const inc = this.incidents.find((i) => i.id === id);
    if (!inc) return null;
    if (inc.feedback) this.learn(inc, inc.feedback.correct, -1); // replace an earlier label
    inc.feedback = { correct, by, ...(note ? { note } : {}) };
    this.learn(inc, correct);
    this.note(inc, `feedback from ${by}: diagnosis ${correct ? "right" : "wrong"}${note ? ` (${note})` : ""}`);
    return inc;
  }

  counts(): Record<"open" | NonNullable<Incident["outcome"]>, number> {
    const c = { open: 0, auto_resolved: 0, approved_fix: 0, fix_failed: 0, escalated: 0, resolved_noise: 0, dry_run: 0 };
    for (const i of this.incidents) if (!FINAL.includes(i.status)) c.open++; else if (i.outcome) c[i.outcome]++;
    return c;
  }

  panel(): PanelData {
    const tone = (i: Incident): "ok" | "warn" | "bad" | "info" =>
      i.status === "resolved" ? "ok" : i.status === "escalated" ? "bad" : i.status === "awaiting_approval" ? "warn" : "info";
    return {
      title: "On-call remediation",
      summary: this.status(),
      items: [...this.incidents].reverse().slice(0, 12).map((i) => ({
        id: i.id,
        title: `${i.alert.name} on ${i.alert.service}`,
        status: i.outcome ?? i.status,
        tone: tone(i),
        time: i.updatedAt,
        lines: [
          i.diagnosis?.top ? `${i.diagnosis.top.cause} · confidence ${i.diagnosis.confidence.toFixed(2)}` : "investigating…",
          ...(i.gate ? [`${i.gate.decision}: ${i.gate.why}`] : []),
          ...(i.action ? [`${i.action.tool} → ${i.action.result ?? "…"}${i.action.approvalId ? ` (${i.action.approvalId})` : ""}`] : []),
          i.timeline.at(-1)!.msg,
        ],
      })),
    };
  }
}

function listView(i: Incident) {
  return {
    id: i.id, status: i.status, outcome: i.outcome, alert: { service: i.alert.service, name: i.alert.name, summary: i.alert.summary },
    cause: i.diagnosis?.top?.cause, runbook: i.diagnosis?.top?.runbook, confidence: i.diagnosis?.confidence, decision: i.gate?.decision, why: i.gate?.why,
    action: i.action ? { tool: i.action.tool, args: i.action.args, result: i.action.result, approvalId: i.action.approvalId } : undefined,
    openedAt: i.openedAt, updatedAt: i.updatedAt,
  };
}

export default definePlugin<OncallOptions>({
  name: "oncall-remediation",
  version: "0.1.0",
  description: "Diagnoses alerts and runs a runbook fix only when it's confident and the possible damage is small; otherwise proposes the fix or pages a human with its diagnosis.",
  parseOptions: parseOncallOptions,
  setup(ctx) {
    const r = new Remediator(ctx);
    const known = new Set(ctx.listTools().map((t) => t.exposedName));
    if (known.size) {
      const missing = Object.entries(ctx.options.tools).filter(([, ref]) => ref && !known.has(ref.tool)).map(([role, ref]) => `${role} (${ref!.tool})`);
      if (missing.length) ctx.log.warn(`tools not found or not allowed for principal ${ctx.principal}: ${missing.join(", ")}`);
    }

    ctx.addRoute("POST", "alerts", async (req) => {
      const { accepted, ignored } = r.ingest(normalizeAlerts(req.body));
      if (req.query.get("wait") === "true") await Promise.all(accepted.map((i) => r.settled(i.id)));
      return { status: 202, body: { incidents: accepted.map(listView), ignored } };
    });
    ctx.addRoute("GET", "incidents", (req) => {
      const limit = Math.min(500, Number(req.query.get("limit") ?? 50));
      const status = req.query.get("status");
      return { incidents: [...r.incidents].reverse().filter((i) => !status || i.status === status).slice(0, limit).map(listView) };
    });
    ctx.addRoute("GET", "incidents/:id", (req) => {
      const inc = r.incidents.find((i) => i.id === req.params.id);
      return inc ? { incident: inc } : { status: 404, body: { error: "no such incident" } };
    });
    ctx.addRoute("POST", "incidents/:id/feedback", (req) => {
      const b = (req.body ?? {}) as { correct?: unknown; note?: unknown; by?: unknown };
      if (typeof b.correct !== "boolean") return { status: 400, body: { error: "send {\"correct\": true|false}" } };
      const inc = r.feedback(req.params.id!, b.correct, typeof b.by === "string" ? b.by : "admin", typeof b.note === "string" ? b.note : undefined);
      return inc ? { incident: listView(inc) } : { status: 404, body: { error: "no such incident" } };
    });
    ctx.addRoute("GET", "stats", () => ({ outcomes: r.counts(), runbooks: r.trust.rows(), paused: r.paused, dryRun: ctx.options.dryRun }));
    ctx.addRoute("POST", "pause", () => { r.setPaused(true); return { paused: true }; });
    ctx.addRoute("POST", "resume", () => { r.setPaused(false); return { paused: false }; });
    ctx.setPanel(() => r.panel());
    return r;
  },
});
