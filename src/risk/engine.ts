import type { InterlockConfig, RiskConfig, UpstreamConfig } from "../config.js";
import type { PluginDetector, PluginProfiler } from "../plugins/types.js";
import type { Assessment, Band, CallContext, Decision, HardRuleHit, Signal, ToolInfo, ToolProfile } from "../types.js";
import { clamp, round } from "../util/common.js";
import { analyzeArgs } from "./detectors/args.js";
import { BehaviorTracker } from "./detectors/behavior.js";
import type { Judge } from "./detectors/judge.js";
import { evaluateRules } from "./detectors/policy.js";
import { TaintTracker } from "./detectors/taint.js";
import type { ImpactAdjustment } from "./detectors/types.js";
import { signal as mkSignal } from "./detectors/types.js";
import { Calibrator } from "./calibration.js";
import { profileTool } from "./profile.js";

/**
 * Two numbers per call:
 *
 *   risk        = max(impact, worst signal severity)
 *                 "how bad would it be if this call is a mistake?"
 *
 *   confidence  = 1 - Π over detector families f of (1 - w_f)
 *                 w_f = max over signals i in f of  c_i * (s_i / risk)
 *                 "how sure are we that the risk is real and not a bad signal?"
 *
 * Independent detectors that agree raise confidence (noisy-OR). Signals from the same
 * detector are correlated, so only the strongest counts. Evidence for a lesser problem
 * only partly supports the worst-case claim (the s_i / risk weight). With no suspicion
 * signals, confidence is 0: nothing says the call is wrong, only that it would hurt if it were.
 *
 * The decision comes from a 3x3 matrix over (risk band, confidence band). Hard rules
 * override it: block > hold > allow.
 */
export function aggregate(impact: number, signals: Signal[]): { risk: number; confidence: number } {
  const risk = clamp(Math.max(impact, ...signals.map((s) => s.severity), 0));
  if (!signals.length || risk === 0) return { risk, confidence: 0 };
  const byFamily = new Map<string, number>();
  for (const s of signals) {
    const w = s.confidence * Math.min(1, s.severity / risk);
    byFamily.set(s.family, Math.max(byFamily.get(s.family) ?? 0, w));
  }
  let miss = 1;
  for (const w of byFamily.values()) miss *= 1 - w;
  return { risk, confidence: clamp(1 - miss) };
}

/** Baseline impact plus argument adjustments (increases capped at +0.35). */
export function adjustedImpact(base: number, adj: ImpactAdjustment[]): number {
  const up = adj.filter((a) => a.delta > 0).reduce((a, b) => a + b.delta, 0);
  const down = adj.filter((a) => a.delta < 0).reduce((a, b) => a + b.delta, 0);
  return clamp(base + Math.min(0.35, up) + down);
}

const rank = (d: Decision) => ({ allow: 0, hold: 1, block: 2 })[d];

export function band(v: number, t: { mid: number; high: number }): Band {
  return v >= t.high ? "high" : v >= t.mid ? "mid" : "low";
}

export function decide(
  risk: number,
  confidence: number,
  hard: HardRuleHit[],
  cfg: Pick<RiskConfig, "thresholds" | "matrix">,
): { decision: Decision; zone: { risk: Band; confidence: Band }; flagged: boolean } {
  const zone = { risk: band(risk, cfg.thresholds.risk), confidence: band(confidence, cfg.thresholds.confidence) };
  let decision: Decision = cfg.matrix[zone.risk][zone.confidence];
  if (hard.some((h) => h.action === "block")) decision = "block";
  else if (hard.some((h) => h.action === "hold")) decision = decision === "block" ? "block" : "hold";
  else if (hard.some((h) => h.action === "allow")) decision = "allow";
  const flagged = decision === "allow" && (zone.confidence !== "low" || zone.risk !== "low");
  return { decision, zone, flagged };
}

export interface EngineDeps {
  calibrator: Calibrator;
  taint: TaintTracker;
  behavior: BehaviorTracker;
  judge?: Judge;
  upstream?: (name: string) => UpstreamConfig | undefined;
  /** Registered by plugins at setup. They can add evidence, never remove it. */
  plugins: {
    detectors: Array<{ plugin: string; detector: PluginDetector }>;
    profilers: Array<{ plugin: string; fn: PluginProfiler }>;
  };
}

export class RiskEngine {
  private profiles = new Map<string, ToolProfile>();

  constructor(private readonly cfg: InterlockConfig, readonly deps: EngineDeps) {}

  static create(cfg: InterlockConfig, extra: Partial<EngineDeps> = {}): RiskEngine {
    return new RiskEngine(cfg, {
      calibrator: extra.calibrator ?? new Calibrator(cfg.risk.calibration),
      taint: extra.taint ?? new TaintTracker(),
      behavior: extra.behavior ?? new BehaviorTracker(cfg.risk.behavior),
      judge: extra.judge,
      upstream: extra.upstream ?? ((n) => cfg.upstreams.find((u) => u.name === n)),
      plugins: extra.plugins ?? { detectors: [], profilers: [] },
    });
  }

  get config(): InterlockConfig {
    return this.cfg;
  }

  profile(tool: ToolInfo): ToolProfile {
    let p = this.profiles.get(tool.exposedName);
    if (!p) {
      p = profileTool(tool, this.cfg, this.deps.upstream?.(tool.upstream), this.deps.plugins.profilers);
      this.profiles.set(tool.exposedName, p);
    }
    return p;
  }

  invalidateProfiles(): void {
    this.profiles.clear();
  }

  /** Gather raw evidence for a call (no calibration, no decision). */
  collect(ctx: CallContext): { profile: ToolProfile; impact: ImpactAdjustment[]; signals: Signal[]; hard: HardRuleHit[] } {
    const r = this.cfg.risk;
    const profile = this.profile(ctx.tool);
    const impact: ImpactAdjustment[] = [];
    const signals: Signal[] = [];
    const hard: HardRuleHit[] = [];
    let patch: Partial<ToolProfile> = {};
    if (r.detectors.args) {
      const o = analyzeArgs(ctx, profile, r);
      signals.push(...o.signals);
      impact.push(...(o.impact ?? []));
      patch = o.profilePatch ?? {};
    }
    // Downstream detectors size their signals by this call's impact, not the tool's baseline:
    // "kubectl get pods" through a shell tool shouldn't inherit the shell's worst case.
    const callProfile = { ...profile, ...patch, impact: adjustedImpact(profile.impact, impact) };
    const pol = evaluateRules(ctx, callProfile, this.cfg.rules);
    signals.push(...pol.signals);
    hard.push(...(pol.hard ?? []));
    if (r.detectors.taint) signals.push(...this.deps.taint.check(ctx, callProfile));
    if (r.detectors.behavior) signals.push(...this.deps.behavior.check(ctx, callProfile));
    this.runPluginDetectors(ctx, callProfile, impact, signals, hard);
    return { profile, impact, signals, hard };
  }

  /**
   * Plugin detectors run after the core ones. Tighten only: signals are added, impact only goes up,
   * and hard rules can hold or block but never allow. A detector that throws (or returns a promise,
   * which means it was written as async) holds the call for a human rather than letting it through.
   */
  private runPluginDetectors(ctx: CallContext, profile: ToolProfile, impact: ImpactAdjustment[], signals: Signal[], hard: HardRuleHit[]): void {
    for (const { plugin, detector } of this.deps.plugins.detectors) {
      const base = `plugin.${plugin}.${detector.id}`;
      let out: ReturnType<PluginDetector["check"]>;
      try {
        out = detector.check(ctx, profile);
        if (out && typeof (out as unknown as Promise<unknown>).then === "function") throw new Error("detectors must be synchronous");
      } catch (e) {
        hard.push({ id: `${base}.error`, action: "hold", reason: `plugin ${plugin} detector ${detector.id} failed (${(e as Error).message}), so a human decides` });
        continue;
      }
      if (!out) continue;
      for (const s of out.signals ?? []) {
        const id = s.id.startsWith(`${plugin}.`) ? s.id : `${plugin}.${s.id}`;
        signals.push(mkSignal(id, base, clamp(s.severity), clamp(s.confidence), s.reason, s.evidence));
      }
      for (const a of out.impact ?? []) if (a.delta > 0) impact.push({ delta: a.delta, reason: `${a.reason} (plugin ${plugin})` });
      for (const h of out.hard ?? []) if (h.action === "hold" || h.action === "block") hard.push({ id: `${base}.${h.id}`, action: h.action, reason: h.reason });
    }
  }

  /** Apply config overrides and learned calibration to raw signals. */
  calibrate(signals: Signal[], tool: string): Signal[] {
    const out: Signal[] = [];
    for (const s of signals) {
      const o = this.cfg.risk.signals[s.id];
      if (o?.disabled) continue;
      const prior = o?.confidence ?? s.prior;
      const severity = o?.severity ?? s.severity;
      out.push({ ...s, severity, prior, confidence: round(this.deps.calibrator.calibrate(s.id, tool, prior, o?.minConfidence ?? 0)) });
    }
    return out;
  }

  /** Turn evidence into an assessment. Pure given the calibrator state; used by eval sweeps too. */
  score(
    profile: ToolProfile,
    impactAdj: ImpactAdjustment[],
    signals: Signal[],
    hard: HardRuleHit[],
    risk: Pick<RiskConfig, "thresholds" | "matrix"> = this.cfg.risk,
  ): Assessment {
    const impact = round(adjustedImpact(profile.impact, impactAdj));
    const agg = aggregate(impact, signals);
    const d = decide(agg.risk, agg.confidence, hard, risk);
    const reasons: string[] = [];
    reasons.push(`impact ${impact.toFixed(2)} (${[...profile.reasons, ...impactAdj.map((a) => a.reason)].join("; ")})`);
    for (const h of [...hard].sort((a, b) => rank(b.action) - rank(a.action))) reasons.push(`${h.id} → ${h.action}: ${h.reason}`);
    for (const s of [...signals].sort((a, b) => b.severity * b.confidence - a.severity * a.confidence))
      reasons.push(`${s.id}: ${s.reason} [severity ${s.severity.toFixed(2)}, confidence ${s.confidence.toFixed(2)}${s.confidence !== s.prior ? ` (prior ${s.prior.toFixed(2)})` : ""}]`);
    reasons.push(`risk ${agg.risk.toFixed(2)} (${d.zone.risk}) × confidence ${agg.confidence.toFixed(2)} (${d.zone.confidence}) → ${d.decision}`);
    return {
      profile,
      impact,
      impactReasons: impactAdj.map((a) => a.reason),
      risk: round(agg.risk),
      confidence: round(agg.confidence),
      zone: d.zone,
      signals,
      hardRules: hard,
      decision: d.decision,
      flagged: d.flagged,
      reasons,
    };
  }

  async assess(ctx: CallContext): Promise<Assessment> {
    const raw = this.collect(ctx);
    const signals = this.calibrate(raw.signals, ctx.tool.exposedName);
    let a = this.score(raw.profile, raw.impact, signals, raw.hard);

    // Gray zone: headed to a human, not clearly bad, no hard rule. Ask the judge for more evidence.
    const j = this.cfg.risk.judge;
    if (this.deps.judge && j.enabled && a.decision === "hold" && !raw.hard.length && a.zone.confidence !== "high") {
      const verdict = await this.deps.judge.evaluate({
        tool: ctx.tool, args: ctx.args, profile: raw.profile, signals, recentUntrusted: this.deps.taint.recentUntrusted(ctx.sessionId),
      });
      if (verdict && verdict.harmfulProbability >= 0.5) {
        const js = this.calibrate([mkSignal("judge.flagged", "judge", a.risk, j.prior, `model judge: ${verdict.reason}`, { rawProbability: verdict.harmfulProbability })], ctx.tool.exposedName);
        a = this.score(raw.profile, raw.impact, [...signals, ...js], raw.hard);
      }
    }
    return a;
  }
}
