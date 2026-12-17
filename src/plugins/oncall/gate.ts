import { clamp, globMatch, round } from "../../util/common.js";
import type { Action, Diagnosis, Evidence, GateResult } from "./model.js";
import type { OncallOptions } from "./options.js";
import { Facts } from "./runbooks.js";

export interface Damage {
  /** 0..1: what goes wrong if this is the wrong action. */
  damage: number;
  reasons: string[];
  /** False: never do this without a human plan (not even as a proposal). */
  allowed: boolean;
  why?: string;
}

/**
 * Possible damage of an action if the diagnosis is wrong. Rolling restarts, scale-ups and turning
 * off a new flag are cheap to be wrong about; anything that causes downtime, touches a datastore,
 * or reverts more than the latest change is not.
 */
export function assessDamage(
  action: Action, e: Evidence, opts: OncallOptions, history: { sameServiceLastHour: number; productionPattern?: string },
): Damage {
  const f = new Facts(e, opts);
  const g = opts.gate;
  const reasons: string[] = [];
  const target = action.service;
  if (action.kind !== "flag_off" && globMatch(g.protectedServices, action.service))
    return { damage: 1, reasons: [`${action.service} is a protected stateful service`], allowed: false, why: `${action.service} is a protected stateful service; changing it needs a human plan` };

  let d = 0;
  const m = f.m(target);
  const serving = !!m && m.rps > 0 && m.errorRate < 0.5;
  const dependents = f.dependents(target);
  switch (action.kind) {
    case "restart":
      d = 0.15;
      reasons.push("rolling restart (0.15)");
      if (m && m.replicas <= 1 && serving) {
        d += 0.3;
        reasons.push("single replica that is still serving: a restart is a full outage (+0.30)");
        if (dependents.length) { const x = Math.min(0.2, 0.05 * dependents.length); d += x; reasons.push(`${dependents.length} services depend on it (+${x.toFixed(2)})`); }
      } else if (m && m.replicas <= 1) reasons.push("single replica, but it isn't serving anyway");
      break;
    case "rollback": {
      d = 0.25;
      reasons.push("rollback to the previous version (0.25)");
      if (action.deployedMinutesAgo > g.rollbackWindowMinutes) { d += 0.3; reasons.push(`the release is ${Math.round(action.deployedMinutesAgo)}m old: rolling back may revert more than the latest change (+0.30)`); }
      if (dependents.length) { const x = Math.min(0.1, 0.03 * dependents.length); d += x; reasons.push(`${dependents.length} services depend on it (+${x.toFixed(2)})`); }
      const { previous } = f.deploy(action.service);
      if (!previous || previous.version !== action.to) return { damage: 1, reasons, allowed: false, why: `${action.to} isn't the version that ran right before ${action.from}` };
      break;
    }
    case "scale_up":
      d = 0.1;
      reasons.push("scale out (0.10): adds capacity, costs money");
      if (action.to <= action.from) return { damage: 1, reasons, allowed: false, why: "the plugin never scales down" };
      if (action.to > g.maxReplicas) return { damage: 1, reasons, allowed: false, why: `${action.to} replicas is over the ${g.maxReplicas} limit` };
      if (action.to / Math.max(1, action.from) > g.maxScaleFactor) { d += 0.2; reasons.push(`more than ${g.maxScaleFactor}x current capacity (+0.20)`); }
      break;
    case "flag_off":
      d = 0.15;
      reasons.push("turn off a flag (0.15): restores the old code path");
      if ((action.changedMinutesAgo ?? Infinity) > 24 * 60) { d += 0.2; reasons.push("the flag has been on for over a day: other things may depend on it now (+0.20)"); }
      break;
  }
  if (history.sameServiceLastHour > 0) { d += 0.2; reasons.push(`the plugin already changed ${target} in the last hour (+0.20)`); }
  const env = Object.entries(e.alert.labels).find(([k]) => /^(env|environment|namespace|cluster|stage)$/i.test(k))?.[1];
  if (env && history.productionPattern && new RegExp(history.productionPattern, "i").test(env)) { d += 0.1; reasons.push(`production (${env}) (+0.10)`); }
  return { damage: round(clamp(d)), reasons, allowed: true };
}

export function describeAction(a: Action): string {
  switch (a.kind) {
    case "restart": return `restart ${a.service}`;
    case "rollback": return `roll ${a.service} back from ${a.from} to ${a.to}`;
    case "scale_up": return `scale ${a.service} from ${a.from} to ${a.to} replicas`;
    case "flag_off": return `turn off feature flag ${a.flag}`;
  }
}

const tick = (ok: boolean, s: string) => `${ok ? "✓" : "✗"} ${s}`;

/**
 * Act alone only when every check passes: confident enough for this kind of action, clearly ahead
 * of the next explanation, and cheap to be wrong about. Short of that, propose the fix for a
 * one-click human approval if the diagnosis is at least plausible; otherwise page with the diagnosis.
 */
export function decide(
  d: Diagnosis, e: Evidence, opts: OncallOptions,
  state: { paused: boolean; actionsLastHour: number; sameServiceLastHour: (s: string) => number; productionPattern?: string },
): GateResult {
  const g = opts.gate;
  const top = d.top;
  if (!top || top.runbook === "none") return { decision: "page", damage: 0, checks: [tick(false, "no runbook explains the evidence")], why: "no runbook explains the evidence" };

  if (top.disposition === "resolve") {
    const checks = [
      tick(d.confidence >= g.minConfidence.resolve, `confidence ${d.confidence.toFixed(2)} (closing as noise needs ${g.minConfidence.resolve})`),
      tick(d.margin >= g.minMargin, `lead over the next explanation ${d.margin.toFixed(2)} (needs ${g.minMargin})`),
    ];
    const ok = checks.every((c) => c.startsWith("✓"));
    return { decision: ok ? "resolve" : "page", damage: 0.05, checks, why: ok ? "transient: recovered without action" : "looks transient, but not sure enough to close it alone" };
  }
  if (!top.action) return { decision: "page", damage: 0, checks: [tick(false, `nothing in reach fixes it (${top.category})`)], why: `${top.category}: needs a human` };

  const dmg = assessDamage(top.action, e, opts, { sameServiceLastHour: state.sameServiceLastHour(top.action.service), productionPattern: state.productionPattern });
  if (!dmg.allowed) return { decision: "page", damage: dmg.damage, checks: [tick(false, dmg.why!)], why: dmg.why! };

  const need = g.minConfidence[top.action.kind];
  const checks = [
    tick(d.confidence >= need, `confidence ${d.confidence.toFixed(2)} (${top.action.kind} needs ${need})`),
    tick(d.margin >= g.minMargin, `lead over the next explanation ${d.margin.toFixed(2)} (needs ${g.minMargin})`),
    tick(dmg.damage <= g.maxDamage, `possible damage ${dmg.damage.toFixed(2)} (limit ${g.maxDamage}: ${dmg.reasons.join("; ")})`),
    tick(state.actionsLastHour < g.maxActionsPerHour, `${state.actionsLastHour} of ${g.maxActionsPerHour} autonomous actions used this hour`),
    tick(!state.paused, state.paused ? "autonomous actions are paused" : "not paused"),
  ];
  if (checks.every((c) => c.startsWith("✓"))) return { decision: "act", damage: dmg.damage, checks, why: `confident (${d.confidence.toFixed(2)}) and low damage (${dmg.damage.toFixed(2)})` };
  const failed = checks.filter((c) => c.startsWith("✗")).map((c) => c.slice(2));
  if (d.confidence >= g.proposeMinConfidence) return { decision: "propose", damage: dmg.damage, checks, why: `not acting alone: ${failed.join("; ")}` };
  return { decision: "page", damage: dmg.damage, checks, why: `not sure enough to propose a fix: ${failed.join("; ")}` };
}
