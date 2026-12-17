import { clamp, round } from "../../util/common.js";
import type { Diagnosis, Evidence, Hypothesis } from "./model.js";
import { Facts, RUNBOOKS, unknownHypothesis, type Runbook } from "./runbooks.js";
import type { OncallOptions } from "./options.js";

/** Two hypotheses that would do the same thing support the same conclusion. */
export function conclusionKey(h: Hypothesis): string {
  const a = h.action;
  if (!a) return `${h.disposition}:${h.category}:${h.service}`;
  switch (a.kind) {
    case "restart": return `restart:${a.service}`;
    case "rollback": return `rollback:${a.service}`;
    case "scale_up": return `scale_up:${a.service}`;
    case "flag_off": return `flag_off:${a.flag}`;
  }
}

/**
 * How much a diagnoser has earned: the posterior mean of a Beta distribution over its verified
 * outcomes, with its prior worth `k` outcomes. Same idea as interlock's signal calibration,
 * pointed the other way: there it learns when alarms are false; here, when fixes are right.
 */
export class TrustBook {
  private counts = new Map<string, { ok: number; bad: number }>();

  constructor(private readonly k: number, private readonly priors: Record<string, number>, private readonly fallback = 0.7) {}

  prior(id: string): number {
    return this.priors[id] ?? (id.startsWith("claude:") ? this.priors["claude"] ?? this.fallback : this.fallback);
  }

  trust(id: string): number {
    const c = this.counts.get(id) ?? { ok: 0, bad: 0 };
    return (this.prior(id) * this.k + c.ok) / (this.k + c.ok + c.bad);
  }

  record(id: string, correct: boolean, weight = 1): void {
    const c = this.counts.get(id) ?? { ok: 0, bad: 0 };
    if (correct) c.ok = Math.max(0, c.ok + weight); else c.bad = Math.max(0, c.bad + weight);
    this.counts.set(id, c);
  }

  rows(): Array<{ id: string; prior: number; ok: number; bad: number; trust: number }> {
    const ids = new Set([...Object.keys(this.priors).filter((k) => k !== "claude"), ...this.counts.keys()]);
    return [...ids].map((id) => ({ id, prior: this.prior(id), ...(this.counts.get(id) ?? { ok: 0, bad: 0 }), trust: round(this.trust(id)) }));
  }

  snapshot(): Record<string, { ok: number; bad: number }> {
    return Object.fromEntries(this.counts);
  }

  load(s?: Record<string, { ok: number; bad: number }>): void {
    for (const [k, v] of Object.entries(s ?? {})) this.counts.set(k, { ok: Number(v.ok) || 0, bad: Number(v.bad) || 0 });
  }
}

export function defaultTrustBook(k: number, runbooks: Runbook[] = RUNBOOKS): TrustBook {
  return new TrustBook(k, { ...Object.fromEntries(runbooks.map((r) => [r.id, r.prior])), claude: 0.7 });
}

/**
 * Rank hypotheses into a diagnosis.
 *
 *   strength(c)  = 1 - Π (1 - score_h)       over hypotheses h that reach conclusion c
 *   share(c)     = strength(c) / Σ strength   how much of all the evidence points to c
 *   evidence     = strength(top) × share(top) strong AND unambiguous
 *   margin       = share(top) - share(runner-up)
 *   confidence   = evidence × trust(top runbook) × 0.9^(missing reads)
 *
 * A textbook case with no competition gives evidence 1.0, so confidence starts at the runbook's
 * trust and moves with its record. A second plausible explanation cuts confidence even when the
 * first one is strong, which is the point: two stories means a human should pick.
 */
export function rank(hypotheses: Hypothesis[], trust: TrustBook, e: Evidence): Diagnosis {
  const notes: string[] = [];
  if (e.gaps.length) notes.push(`missing evidence: ${e.gaps.join("; ")}`);
  const penalty = 0.9 ** e.gaps.length;
  if (!hypotheses.length) {
    const u = unknownHypothesis(e);
    return { hypotheses: [u], top: u, evidence: 0, margin: 0, trust: 1, confidence: 0, notes: [...notes, "no runbook matched the evidence"] };
  }
  const groups = new Map<string, Hypothesis[]>();
  for (const h of hypotheses) groups.set(conclusionKey(h), [...(groups.get(conclusionKey(h)) ?? []), h]);
  const scored = [...groups.values()]
    .map((hs) => ({ hs: [...hs].sort((a, b) => b.score - a.score), strength: 1 - hs.reduce((p, h) => p * (1 - h.score), 1) }))
    .sort((a, b) => b.strength - a.strength);
  const total = scored.reduce((a, g) => a + g.strength, 0);
  const [g1, g2] = scored;
  const share1 = g1!.strength / total;
  const share2 = g2 ? g2.strength / total : 0;
  const top = g1!.hs[0]!;
  if (g1!.hs.length > 1) notes.push(`${g1!.hs.map((h) => h.runbook).join(" and ")} agree on ${conclusionKey(top)}`);
  if (g2) notes.push(`runner-up: ${g2.hs[0]!.cause} (evidence ${round(g2.strength, 2)})`);
  const evidence = g1!.strength * share1;
  const t = trust.trust(top.runbook);
  const ordered = scored.flatMap((g) => g.hs);
  return {
    hypotheses: ordered,
    top,
    evidence: round(evidence),
    margin: round(share1 - share2),
    trust: round(t),
    confidence: round(clamp(evidence * t * penalty, 0, 0.99)),
    notes,
  };
}

/** Run every runbook over the evidence. A runbook that throws is skipped and noted. */
export function diagnose(e: Evidence, opts: OncallOptions, trust: TrustBook, runbooks: Runbook[] = RUNBOOKS): Diagnosis {
  const f = new Facts(e, opts);
  const hyps: Hypothesis[] = [];
  const failed: string[] = [];
  for (const rb of runbooks) {
    try {
      hyps.push(...rb.diagnose(f));
    } catch (err) {
      failed.push(`${rb.id} (${(err as Error).message})`);
    }
  }
  const d = rank(hyps, trust, e);
  if (failed.length) d.notes.push(`runbooks that failed: ${failed.join(", ")}`);
  return d;
}

/**
 * Combine with a second, independent diagnoser. If both reach the same conclusion, the answer is
 * wrong only if both are wrong: 1 - (1 - a)(1 - b). If they disagree, confidence drops to at most
 * the other's doubt and the margin to zero, so the gate won't act on either story alone.
 */
export function combine(d: Diagnosis, second: Hypothesis | null, secondConfidence: number, label: string): Diagnosis {
  if (!second || !d.top) return d;
  const agree = conclusionKey(second) === conclusionKey(d.top);
  if (agree)
    return {
      ...d,
      confidence: round(clamp(1 - (1 - d.confidence) * (1 - secondConfidence), 0, 0.99)),
      notes: [...d.notes, `${label} agrees (${round(secondConfidence, 2)}): ${second.cause}`],
    };
  return {
    ...d,
    hypotheses: [...d.hypotheses, second],
    confidence: round(Math.min(d.confidence, 1 - secondConfidence)),
    margin: 0,
    notes: [...d.notes, `${label} disagrees (${round(secondConfidence, 2)}): ${second.cause}`],
  };
}
