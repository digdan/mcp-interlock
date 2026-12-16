import type { RiskConfig } from "../config.js";
import { clamp } from "../util/common.js";

interface Counts { tp: number; fp: number }

/**
 * Split one human label across the signals of a call, by each signal's contribution to
 * the confidence score (confidence x severity share). A weak signal that happened to be
 * present when a human said "no" gets little of the credit.
 */
export function creditWeights(signals: Array<{ id: string; severity: number; confidence: number }>, risk: number): Array<{ id: string; weight: number }> {
  const raw = signals.map((s) => ({ id: s.id, w: s.confidence * Math.min(1, risk > 0 ? s.severity / risk : 1) }));
  const total = raw.reduce((a, b) => a + b.w, 0);
  if (total <= 0) return signals.map((s) => ({ id: s.id, weight: 1 / signals.length }));
  return raw.map((r) => ({ id: r.id, weight: r.w / total }));
}

/**
 * Learns how much to trust each signal from what humans decide.
 *
 * Every held call is a labeled example. If a human denies it, the signals that fired were right
 * (true positives); if a human approves it, they were false alarms. The label is split across the
 * signals by `creditWeights`. Confidence is the posterior mean of a Beta distribution, using the
 * detector's prior confidence as pseudo-counts:
 *
 *   global(signal)      = (prior * k  + tp_g) / (k  + tp_g + fp_g)
 *   perTool(signal, t)  = (global * k2 + tp_t) / (k2 + tp_t + fp_t)
 *
 * So a noisy detector quiets down for the tool where it keeps crying wolf, without going quiet
 * everywhere else. `minConfidence` floors stop critical detectors from being trained to zero.
 */
export class Calibrator {
  private global = new Map<string, Counts>();
  private perTool = new Map<string, Counts>();

  constructor(private readonly cfg: RiskConfig["calibration"]) {}

  calibrate(signalId: string, tool: string, prior: number, minConfidence = 0): number {
    const k = this.cfg.priorStrength;
    const g = this.global.get(signalId) ?? { tp: 0, fp: 0 };
    const cg = (prior * k + g.tp) / (k + g.tp + g.fp);
    const k2 = this.cfg.toolPriorStrength;
    const t = this.perTool.get(`${signalId}@${tool}`) ?? { tp: 0, fp: 0 };
    const ct = (cg * k2 + t.tp) / (k2 + t.tp + t.fp);
    return clamp(Math.max(ct, minConfidence), this.cfg.floor, this.cfg.ceiling);
  }

  /**
   * outcome "harmful": the alarms were right. "benign": they were false alarms.
   * Pass ids for equal credit, or {id, weight} entries (see `creditWeights`) to split one
   * label across the signals in proportion to how much each drove the decision.
   */
  record(signals: Array<string | { id: string; weight: number }>, tool: string, outcome: "harmful" | "benign", scale = 1): void {
    const merged = new Map<string, number>();
    for (const s of signals) {
      const [id, w] = typeof s === "string" ? [s, 1] : [s.id, s.weight];
      merged.set(id, Math.max(merged.get(id) ?? 0, w));
    }
    for (const [id, w] of merged) {
      const weight = w * scale;
      for (const [map, key] of [[this.global, id], [this.perTool, `${id}@${tool}`]] as const) {
        const c = map.get(key) ?? { tp: 0, fp: 0 };
        // Negative weights retract an earlier label (e.g. an approved call later reported as harmful).
        if (outcome === "harmful") c.tp = Math.max(0, c.tp + weight);
        else c.fp = Math.max(0, c.fp + weight);
        map.set(key, c);
      }
    }
  }

  stats(): Array<{ signal: string; tool?: string; tp: number; fp: number; precision: number }> {
    const rows: Array<{ signal: string; tool?: string; tp: number; fp: number; precision: number }> = [];
    for (const [k, c] of this.global) rows.push({ signal: k, ...c, precision: c.tp / Math.max(1, c.tp + c.fp) });
    for (const [k, c] of this.perTool) {
      const [signal, tool] = k.split("@") as [string, string];
      rows.push({ signal, tool, ...c, precision: c.tp / Math.max(1, c.tp + c.fp) });
    }
    return rows.sort((a, b) => b.tp + b.fp - (a.tp + a.fp));
  }

  snapshot(): { global: Record<string, Counts>; perTool: Record<string, Counts> } {
    return { global: Object.fromEntries(this.global), perTool: Object.fromEntries(this.perTool) };
  }

  load(snap?: { global?: Record<string, Counts>; perTool?: Record<string, Counts> }): void {
    for (const [k, v] of Object.entries(snap?.global ?? {})) this.global.set(k, { ...v });
    for (const [k, v] of Object.entries(snap?.perTool ?? {})) this.perTool.set(k, { ...v });
  }
}
