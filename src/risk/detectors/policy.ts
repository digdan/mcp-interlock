import type { Condition, RuleConfig } from "../../config.js";
import type { CallContext, HardRuleHit, Signal, ToolProfile } from "../../types.js";
import { getPath, globMatch } from "../../util/common.js";
import { signal, type DetectorOutput } from "./types.js";

/**
 * Operator-written rules. A rule with `action` is hard: it forces the decision.
 * A rule with `signal` is soft: it becomes a scored, calibrated signal like any detector's.
 */
export function evaluateRules(ctx: CallContext, profile: ToolProfile, rules: RuleConfig[]): DetectorOutput {
  const hard: HardRuleHit[] = [];
  const signals: Signal[] = [];
  for (const rule of rules) {
    if (!matches(rule, ctx, profile)) continue;
    const reason = rule.reason ?? rule.description ?? `matched rule ${rule.id}`;
    if (rule.action) hard.push({ id: `rule.${rule.id}`, action: rule.action, reason });
    if (rule.signal) signals.push(signal(`rule.${rule.id}`, `rule.${rule.id}`, rule.signal.severity, rule.signal.confidence, reason));
  }
  return { signals, hard };
}

function matches(rule: RuleConfig, ctx: CallContext, profile: ToolProfile): boolean {
  const m = rule.match;
  if (m.tool !== undefined && !globMatch(m.tool, ctx.tool.exposedName)) return false;
  if (m.principal !== undefined && !globMatch(m.principal, ctx.principal)) return false;
  if (m.class !== undefined && !(Array.isArray(m.class) ? m.class : [m.class]).includes(profile.class)) return false;
  for (const [path, cond] of Object.entries(m.args ?? {})) if (!test(getPath(ctx.args, path), cond)) return false;
  if (m.agentConfidence !== undefined && !test(ctx.agentConfidence ?? 0, m.agentConfidence)) return false;
  return true;
}

function asRegex(s: string): RegExp | null {
  const m = /^\/(.*)\/([a-z]*)$/.exec(s);
  return m ? new RegExp(m[1]!, m[2]) : null;
}

export function test(value: unknown, cond: Condition): boolean {
  if (typeof cond === "string") {
    const re = asRegex(cond);
    if (re) return typeof value === "string" && re.test(value);
    return value === cond;
  }
  if (typeof cond === "number" || typeof cond === "boolean") return value === cond;
  const c = cond;
  if (c.exists !== undefined && (value !== undefined) !== c.exists) return false;
  if (c.eq !== undefined && value !== c.eq) return false;
  if (c.ne !== undefined && value === c.ne) return false;
  const n = typeof value === "number" ? value : typeof value === "string" && value.trim() !== "" ? Number(value) : NaN;
  if (c.gt !== undefined && !(n > c.gt)) return false;
  if (c.gte !== undefined && !(n >= c.gte)) return false;
  if (c.lt !== undefined && !(n < c.lt)) return false;
  if (c.lte !== undefined && !(n <= c.lte)) return false;
  if (c.matches !== undefined && !(typeof value === "string" && new RegExp(c.matches, "i").test(value))) return false;
  if (c.notMatches !== undefined && typeof value === "string" && new RegExp(c.notMatches, "i").test(value)) return false;
  if (c.contains !== undefined && !(typeof value === "string" && value.includes(c.contains))) return false;
  if (c.in !== undefined && !c.in.includes(value)) return false;
  if (c.notIn !== undefined && c.notIn.includes(value)) return false;
  return true;
}
