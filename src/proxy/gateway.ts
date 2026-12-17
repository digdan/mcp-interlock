import { EventEmitter } from "node:events";
import { mkdirSync, readFileSync, writeFileSync, existsSync, renameSync } from "node:fs";
import { dirname } from "node:path";
import type { InterlockConfig } from "../config.js";
import { ApprovalQueue, attachNotifiers, type Approval } from "../controls/approvals.js";
import { AuditLog } from "../controls/audit.js";
import { Authenticator, type Principal } from "../controls/auth.js";
import { IdempotencyStore } from "../controls/idempotency.js";
import { RateLimiter } from "../controls/ratelimit.js";
import { AnthropicJudge } from "../risk/detectors/judge.js";
import { RiskEngine } from "../risk/engine.js";
import { creditWeights } from "../risk/calibration.js";
import { isHidden } from "../risk/profile.js";
import type { PluginHost } from "../plugins/host.js";
import { META_AGENT_CONFIDENCE, META_AGENT_RATIONALE, META_DECISION, META_IDEMPOTENCY_KEY, META_REQUIRE_APPROVAL, type Assessment, type ToolInfo, type ToolResult } from "../types.js";
import { canonicalJson, log, sha256, shortId } from "../util/common.js";
import { redact } from "../util/secrets.js";
import { UpstreamManager } from "./upstreams.js";

export interface CallRequest {
  principal: Principal;
  sessionId: string;
  name: string;
  args: Record<string, unknown>;
  meta?: Record<string, unknown>;
  /** Ask the human through the agent's client. Resolves "approved", "denied", or null (no answer). */
  elicit?: (message: string) => Promise<"approved" | "denied" | null>;
  signal?: AbortSignal;
}

type Outcome = "executed" | "blocked" | "held" | "denied" | "rate_limited" | "replayed" | "joined" | "error" | "unauthorized" | "unknown_tool";

interface CallRecordInput {
  callId: string;
  req: CallRequest;
  tool?: ToolInfo;
  outcome: Outcome;
  assessment?: Assessment;
  approval?: Approval;
  idempotency?: "explicit" | "auto";
  latencyMs?: number;
  isError?: boolean;
  result?: ToolResult;
  note?: string;
}

/** The pipeline every tool call goes through. */
export class Gateway extends EventEmitter {
  readonly auth: Authenticator;
  readonly rate: RateLimiter;
  readonly idem: IdempotencyStore;
  readonly approvals: ApprovalQueue;
  readonly audit: AuditLog;
  readonly engine: RiskEngine;
  /** Set when plugins are attached. */
  plugins?: PluginHost;
  /** Each plugin's persisted state, by plugin name. Saved with calibration in the state file. */
  readonly pluginState = new Map<string, unknown>();
  private recentCalls = new Map<string, { tool: string; credit: Array<{ id: string; weight: number }>; approved?: boolean }>();
  private saveTimer: NodeJS.Timeout | null = null;
  private sweeper: NodeJS.Timeout;

  constructor(readonly cfg: InterlockConfig, readonly upstreams: UpstreamManager) {
    super();
    this.auth = new Authenticator(cfg.principals);
    this.rate = new RateLimiter(cfg.rateLimits);
    this.idem = new IdempotencyStore(cfg.idempotency);
    this.approvals = new ApprovalQueue(cfg.approvals.ttlMs);
    this.audit = new AuditLog(cfg.audit.path);
    this.engine = RiskEngine.create(cfg, {
      judge: cfg.risk.judge.enabled ? new AnthropicJudge(cfg.risk.judge) : undefined,
      upstream: (n) => upstreams.config(n),
    });
    this.loadState();
    attachNotifiers(this.approvals, cfg);
    this.approvals.on("resolved", (a: Approval) => this.onApprovalResolved(a));
    upstreams.on("toolsChanged", () => {
      this.engine.invalidateProfiles();
      this.emit("toolsChanged");
    });
    this.sweeper = setInterval(() => this.idem.sweep(), 60_000);
    this.sweeper.unref();
  }

  // ---- tools/list -----------------------------------------------------------

  listTools(p: Principal): Array<Record<string, unknown>> {
    return this.upstreams
      .list()
      .filter((t) => !isHidden(t, this.cfg) && this.auth.authorize(p, t.exposedName).ok)
      .map((t) => ({
        name: t.exposedName,
        ...(t.title ? { title: t.title } : {}),
        description: t.description ?? "",
        inputSchema: t.inputSchema,
        ...(t.outputSchema ? { outputSchema: t.outputSchema } : {}),
        ...(t.annotations ? { annotations: t.annotations } : {}),
      }));
  }

  // ---- tools/call -----------------------------------------------------------

  async callTool(req: CallRequest): Promise<ToolResult> {
    const callId = shortId("call_");
    const tool = this.upstreams.resolve(req.name);
    if (!tool || isHidden(tool, this.cfg)) {
      this.record({ callId, req, outcome: "unknown_tool" });
      return textResult(`Unknown tool: ${req.name}`, true);
    }

    const authz = this.auth.authorize(req.principal, tool.exposedName);
    if (!authz.ok) {
      this.engine.deps.behavior.recordDenied(req.sessionId, tool.exposedName);
      this.record({ callId, req, tool, outcome: "unauthorized", note: authz.reason });
      return this.decorate(textResult(`Not permitted: ${authz.reason}. The call was not executed.`, true), { callId, decision: "block" });
    }

    const profile = this.engine.profile(tool);
    const explicit = typeof req.meta?.[META_IDEMPOTENCY_KEY] === "string" ? (req.meta[META_IDEMPOTENCY_KEY] as string) : undefined;
    const idk = this.idem.key(req.principal.id, tool.exposedName, req.args, explicit, profile.readOnly);
    const idemKind = idk ? (idk.explicit ? "explicit" : "auto") : undefined;
    // Held calls are remembered under this key so the same call, retried, picks up the human's decision.
    const holdKey = idk?.key ?? `h:${sha256(canonicalJson({ p: req.principal.id, t: tool.exposedName, a: req.args }))}`;

    // Retries: replay, join, or pick up a human decision.
    {
      const e = this.idem.get(holdKey);
      if (e?.state === "done") {
        this.record({ callId, req, tool, outcome: "replayed", idempotency: idemKind, note: `original ${e.callId}` });
        return this.decorate(structuredClone(e.result), { callId, decision: "allow", replayedFrom: e.callId, executed: true });
      }
      if (e?.state === "inflight") {
        const r = await e.promise;
        this.record({ callId, req, tool, outcome: "joined", idempotency: idemKind });
        return structuredClone(r);
      }
      if (e?.state === "held") {
        const a = await this.approvals.wait(e.approvalId, this.cfg.approvals.waitMs, req.signal);
        if (a?.status === "approved") {
          if (!idk) this.idem.delete(holdKey); // one approval, one execution
          return this.execute(callId, req, tool, idk, idemKind, undefined, a);
        }
        if (a?.status === "denied") {
          this.record({ callId, req, tool, outcome: "denied", approval: a, idempotency: idemKind });
          return this.decorate(deniedResult(a), { callId, decision: "block", approvalId: a.id });
        }
        if (a?.status === "pending") {
          this.record({ callId, req, tool, outcome: "held", approval: a, idempotency: idemKind, note: "retry while pending" });
          return this.decorate(pendingResult(a, null), { callId, decision: "hold", approvalId: a.id });
        }
        this.idem.delete(holdKey); // expired: assess afresh
      }
    }

    const rl = this.rate.check(req.principal.id, tool.exposedName);
    if (!rl.ok) {
      this.record({ callId, req, tool, outcome: "rate_limited", note: rl.rule });
      return this.decorate(
        textResult(`Rate limit "${rl.rule}" exceeded for ${tool.exposedName}. Not executed. Retry after ${Math.ceil(rl.retryAfterMs / 1000)}s.`, true),
        { callId, decision: "block" },
      );
    }

    let assessment: Assessment;
    try {
      assessment = await this.engine.assess({ callId, principal: req.principal.id, sessionId: req.sessionId, tool, args: req.args, now: Date.now(), agentConfidence: agentConfidence(req) });
    } catch (e) {
      // Fail closed: if we can't assess it, it doesn't run.
      this.record({ callId, req, tool, outcome: "error", note: `assessment failed: ${(e as Error).message}` });
      return this.decorate(textResult(`interlock could not assess this call, so it was not executed (${callId}).`, true), { callId, decision: "block" });
    }
    let decision = this.cfg.mode === "shadow" ? "allow" : assessment.decision;
    // A caller may always ask for a human, even in shadow mode: that's its choice, not interlock intervening.
    if (req.meta?.[META_REQUIRE_APPROVAL] === true && decision === "allow") {
      decision = "hold";
      const hit = { id: "agent.requested_approval", action: "hold" as const, reason: "the caller asked for a human to approve this call" };
      assessment = { ...assessment, decision: "hold", hardRules: [...assessment.hardRules, hit], reasons: [assessment.reasons[0]!, `${hit.id} → hold: ${hit.reason}`, ...assessment.reasons.slice(1)] };
    }

    if (decision === "block") {
      this.engine.deps.behavior.recordDenied(req.sessionId, tool.exposedName);
      this.record({ callId, req, tool, outcome: "blocked", assessment, idempotency: idemKind });
      return this.decorate(blockedResult(assessment, callId), { callId, decision: "block", assessment });
    }

    if (decision === "hold") {
      const approval = this.approvals.create({
        callId,
        principal: req.principal.id,
        sessionId: req.sessionId,
        tool: tool.exposedName,
        args: redact(req.args),
        risk: assessment.risk,
        confidence: assessment.confidence,
        reasons: withRationale(assessment.reasons, req),
        signalIds: assessment.signals.map((s) => s.id),
        credit: creditWeights(assessment.signals, assessment.risk),
        idempotencyKey: explicit,
      });
      this.idem.held(holdKey, approval.id, Math.max(idk?.ttl ?? 0, this.cfg.approvals.ttlMs));

      if (this.cfg.approvals.elicit && req.elicit) {
        req
          .elicit(elicitMessage(tool, assessment, approval))
          .then((answer) => {
            if (answer && this.approvals.get(approval.id)?.status === "pending") this.approvals.resolve(approval.id, answer, `elicitation:${req.principal.id}`);
          })
          .catch((e: Error) => log.debug(`elicitation failed: ${e.message}`));
      }

      const a = await this.approvals.wait(approval.id, this.cfg.approvals.waitMs, req.signal);
      if (a.status === "approved") {
        if (!idk) this.idem.delete(holdKey);
        return this.execute(callId, req, tool, idk, idemKind, assessment, a);
      }
      if (a.status === "denied") {
        this.engine.deps.behavior.recordDenied(req.sessionId, tool.exposedName);
        this.record({ callId, req, tool, outcome: "denied", assessment, approval: a, idempotency: idemKind });
        return this.decorate(deniedResult(a), { callId, decision: "block", approvalId: a.id, assessment });
      }
      this.record({ callId, req, tool, outcome: "held", assessment, approval: a, idempotency: idemKind });
      return this.decorate(pendingResult(a, assessment), { callId, decision: "hold", approvalId: a.id, assessment });
    }

    return this.execute(callId, req, tool, idk, idemKind, assessment);
  }

  private async execute(
    callId: string,
    req: CallRequest,
    tool: ToolInfo,
    idk: { key: string; ttl: number; explicit: boolean } | null,
    idemKind: "explicit" | "auto" | undefined,
    assessment?: Assessment,
    approval?: Approval,
  ): Promise<ToolResult> {
    const profile = this.engine.profile(tool);
    const started = Date.now();
    const run = async (): Promise<ToolResult> => {
      try {
        const result = await this.upstreams.call(tool, req.args, req.signal);
        const { injection } = this.engine.deps.taint.ingest(req.sessionId, callId, tool.exposedName, profile, result);
        this.engine.deps.behavior.recordExecuted(req.principal.id, tool.exposedName);
        this.rememberCall(callId, tool.exposedName, assessment, approval);
        this.saveStateSoon();
        this.record({
          callId, req, tool, outcome: "executed", assessment, approval, idempotency: idemKind,
          latencyMs: Date.now() - started, isError: !!result.isError, result,
          note: injection.length ? `untrusted output with injection markers: ${injection.join(", ")}` : undefined,
        });
        return this.decorate(result, {
          callId,
          decision: assessment?.decision === "hold" || approval ? "hold" : "allow",
          executed: true,
          approvalId: approval?.id,
          assessment,
          shadow: this.cfg.mode === "shadow" && assessment && assessment.decision !== "allow" ? assessment.decision : undefined,
        });
      } catch (e) {
        this.record({ callId, req, tool, outcome: "error", assessment, approval, idempotency: idemKind, latencyMs: Date.now() - started, note: (e as Error).message });
        throw e;
      }
    };

    if (!idk) {
      try { return await run(); } catch (e) { return textResult(`Upstream error: ${(e as Error).message}`, true); }
    }
    const p = run();
    this.idem.inflight(idk.key, p.catch((e: Error) => textResult(`Upstream error: ${e.message}`, true)), idk.ttl);
    try {
      const r = await p;
      if (r.isError && !idk.explicit) this.idem.delete(idk.key);
      else this.idem.done(idk.key, r, idk.ttl, callId);
      return r;
    } catch (e) {
      this.idem.delete(idk.key); // unknown outcome: let a retry through
      return textResult(`Upstream error: ${(e as Error).message}`, true);
    }
  }

  // ---- learning ---------------------------------------------------------------

  private onApprovalResolved(a: Approval): void {
    if (a.status === "approved" || a.status === "denied") {
      this.engine.deps.calibrator.record(a.credit ?? a.signalIds, a.tool, a.status === "denied" ? "harmful" : "benign");
      if (a.status === "approved") this.recentCalls.set(a.callId, { tool: a.tool, credit: a.credit ?? a.signalIds.map((id) => ({ id, weight: 1 })), approved: true });
      this.saveStateSoon();
    }
    this.audit.append("approval_resolved", { approvalId: a.id, callId: a.callId, tool: a.tool, status: a.status, by: a.decidedBy, note: a.note });
  }

  private rememberCall(callId: string, tool: string, a?: Assessment, approval?: Approval): void {
    const credit = a ? creditWeights(a.signals, a.risk) : approval?.credit ?? [];
    this.recentCalls.set(callId, { tool, credit, approved: !!approval });
    if (this.recentCalls.size > 5000) this.recentCalls.delete(this.recentCalls.keys().next().value!);
  }

  /** Post-hoc label for a call that ran: "harmful" if it turned out to be a mistake. */
  feedback(callId: string, verdict: "harmful" | "benign", by = "unknown"): { ok: boolean; reason?: string } {
    const c = this.recentCalls.get(callId);
    if (!c) return { ok: false, reason: "unknown or expired call id" };
    if (c.approved && verdict === "harmful") this.engine.deps.calibrator.record(c.credit, c.tool, "benign", -1);
    this.engine.deps.calibrator.record(c.credit, c.tool, verdict);
    this.audit.append("feedback", { callId, tool: c.tool, verdict, by, signals: c.credit.map((x) => x.id) });
    this.saveStateSoon();
    return { ok: true };
  }

  // ---- audit ------------------------------------------------------------------

  private record(r: CallRecordInput): void {
    const a = r.assessment;
    this.audit.append("tool_call", {
      callId: r.callId,
      principal: r.req.principal.id,
      sessionId: r.req.sessionId,
      tool: r.tool?.exposedName ?? r.req.name,
      upstream: r.tool?.upstream,
      args: redact(r.req.args),
      outcome: r.outcome,
      mode: this.cfg.mode,
      ...(a ? {
        decision: a.decision,
        risk: a.risk,
        confidence: a.confidence,
        impact: a.impact,
        zone: a.zone,
        flagged: a.flagged,
        signals: a.signals.map((s) => ({ id: s.id, severity: s.severity, confidence: s.confidence, prior: s.prior, reason: s.reason })),
        hardRules: a.hardRules,
      } : {}),
      ...(r.approval ? { approval: { id: r.approval.id, status: r.approval.status, by: r.approval.decidedBy } } : {}),
      ...(r.idempotency ? { idempotency: r.idempotency } : {}),
      ...(agentConfidence(r.req) !== undefined ? { agentConfidence: agentConfidence(r.req) } : {}),
      ...(typeof r.req.meta?.[META_AGENT_RATIONALE] === "string" ? { agentRationale: redact(String(r.req.meta[META_AGENT_RATIONALE]).slice(0, 500)) } : {}),
      ...(r.latencyMs !== undefined ? { latencyMs: r.latencyMs } : {}),
      ...(r.isError !== undefined ? { isError: r.isError } : {}),
      ...(r.note ? { note: r.note } : {}),
      ...(this.cfg.audit.includeResults && r.result ? { result: redact(r.result) } : {}),
    });
    this.emit("call", {
      callId: r.callId, outcome: r.outcome, tool: r.tool?.exposedName ?? r.req.name, principal: r.req.principal.id, sessionId: r.req.sessionId,
      ...(a ? { decision: a.decision, risk: a.risk, confidence: a.confidence } : {}),
    });
  }

  private decorate(
    result: ToolResult,
    d: { callId: string; decision: string; approvalId?: string; assessment?: Assessment; replayedFrom?: string; shadow?: string; executed?: boolean },
  ): ToolResult {
    result._meta = {
      ...(result._meta ?? {}),
      [META_DECISION]: {
        callId: d.callId,
        decision: d.decision,
        /** Whether the upstream call ran (or this is a replay of one that did). */
        executed: d.executed === true,
        ...(d.assessment ? { risk: d.assessment.risk, confidence: d.assessment.confidence } : {}),
        ...(d.approvalId ? { approvalId: d.approvalId } : {}),
        ...(d.replayedFrom ? { replayedFrom: d.replayedFrom } : {}),
        ...(d.shadow ? { shadowDecision: d.shadow } : {}),
      },
    };
    return result;
  }

  // ---- state ------------------------------------------------------------------

  private loadState(): void {
    const p = this.cfg.state.path;
    if (!p || !existsSync(p)) return;
    try {
      const s = JSON.parse(readFileSync(p, "utf8")) as { calibration?: unknown; behavior?: unknown; plugins?: Record<string, unknown> };
      this.engine.deps.calibrator.load(s.calibration as never);
      this.engine.deps.behavior.load(s.behavior as never);
      for (const [k, v] of Object.entries(s.plugins ?? {})) this.pluginState.set(k, v);
      log.info(`loaded learned state from ${p}`);
    } catch (e) {
      log.warn(`could not load state ${p}: ${(e as Error).message}`);
    }
  }

  /** Save learned state shortly (debounced). */
  persistSoon(): void {
    this.saveStateSoon();
  }

  private saveStateSoon(): void {
    if (!this.cfg.state.path || this.saveTimer) return;
    this.saveTimer = setTimeout(() => { this.saveTimer = null; this.saveState(); }, 500);
    this.saveTimer.unref();
  }

  saveState(): void {
    const p = this.cfg.state.path;
    if (!p) return;
    mkdirSync(dirname(p), { recursive: true });
    const tmp = `${p}.tmp`;
    const plugins = this.pluginState.size ? { plugins: Object.fromEntries(this.pluginState) } : {};
    writeFileSync(tmp, JSON.stringify({ calibration: this.engine.deps.calibrator.snapshot(), behavior: this.engine.deps.behavior.snapshot(), ...plugins }, null, 2));
    renameSync(tmp, p);
  }

  async close(): Promise<void> {
    await this.plugins?.stop();
    clearInterval(this.sweeper);
    if (this.saveTimer) clearTimeout(this.saveTimer);
    this.saveState();
    await this.upstreams.close();
  }
}

/** Reviewers see the caller's own one-line rationale, labeled as its claim. */
function withRationale(reasons: string[], req: CallRequest): string[] {
  const r = req.meta?.[META_AGENT_RATIONALE];
  if (typeof r !== "string" || !r.trim()) return reasons;
  return [reasons[0]!, `caller's rationale: ${String(redact(r.trim())).slice(0, 300)}`, ...reasons.slice(1)];
}

function agentConfidence(req: CallRequest): number | undefined {
  const v = req.meta?.[META_AGENT_CONFIDENCE];
  return typeof v === "number" && Number.isFinite(v) ? Math.min(1, Math.max(0, v)) : undefined;
}

// ---- results the agent sees ---------------------------------------------------

function textResult(text: string, isError = false): ToolResult {
  return { content: [{ type: "text", text }], isError };
}

function topReasons(a: Assessment, n = 4): string {
  return a.reasons.slice(1, 1 + n).map((r) => `- ${r}`).join("\n");
}

function blockedResult(a: Assessment, callId: string): ToolResult {
  return textResult(
    `BLOCKED by interlock (${callId}). The call was not executed.\n` +
      `Risk ${a.risk.toFixed(2)}, confidence ${a.confidence.toFixed(2)}.\n${topReasons(a)}\n` +
      `Do not retry this with different wording or another tool. Tell the user what you were trying to do and ask how to proceed.`,
    true,
  );
}

function pendingResult(ap: Approval, a: Assessment | null): ToolResult {
  return textResult(
    `HELD for human approval (approval ${ap.id}). The call has NOT been executed yet.\n` +
      (a ? `Risk ${a.risk.toFixed(2)}, confidence ${a.confidence.toFixed(2)}.\n${topReasons(a)}\n` : "") +
      `Tell the user it is waiting for approval. Once approved, retry the exact same call (same arguments) and it will run once.`,
    true,
  );
}

function deniedResult(ap: Approval): ToolResult {
  return textResult(
    `DENIED by a human reviewer (${ap.decidedBy ?? "reviewer"}, approval ${ap.id}). The call was not executed.` +
      (ap.note ? `\nReviewer note: ${ap.note}` : "") +
      `\nDo not retry it. Ask the user how to proceed.`,
    true,
  );
}

function elicitMessage(tool: ToolInfo, a: Assessment, ap: Approval): string {
  return `Interlock is holding a tool call for your approval (${ap.id}).\n\nTool: ${tool.exposedName}\nArguments: ${JSON.stringify(ap.args).slice(0, 600)}\n` +
    `Risk ${a.risk.toFixed(2)}, confidence ${a.confidence.toFixed(2)}\n${topReasons(a, 3)}`;
}
