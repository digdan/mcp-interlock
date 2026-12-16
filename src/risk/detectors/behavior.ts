import type { RiskConfig } from "../../config.js";
import type { CallContext, Signal, ToolProfile } from "../../types.js";
import { signal } from "./types.js";

/**
 * Behavioral signals: is this call unusual for this principal?
 * These are deliberately low-confidence by default. They rarely mean much alone,
 * but they corroborate other evidence.
 */
export class BehaviorTracker {
  private seenTools = new Map<string, Set<string>>();
  private attempts = new Map<string, number[]>();
  private denials = new Map<string, Array<{ tool: string; at: number }>>();

  constructor(private readonly cfg: RiskConfig["behavior"]) {}

  check(ctx: CallContext, profile: ToolProfile): Signal[] {
    const signals: Signal[] = [];
    const tool = ctx.tool.exposedName;

    if (!profile.readOnly && profile.impact >= 0.4 && !this.seenTools.get(ctx.principal)?.has(tool))
      signals.push(signal("behavior.novel_tool", "behavior", profile.impact, 0.15, `first time ${ctx.principal} has used ${tool}`));

    const key = `${ctx.principal}|${tool}`;
    const cutoff = ctx.now - this.cfg.burstWindowMs;
    const recent = (this.attempts.get(key) ?? []).filter((t) => t >= cutoff);
    recent.push(ctx.now);
    this.attempts.set(key, recent.slice(-200));
    if (!profile.readOnly && recent.length >= this.cfg.burstCount)
      signals.push(signal("behavior.burst", "behavior", Math.max(profile.impact, 0.6), 0.5,
        `${recent.length} calls to ${tool} in ${Math.round(this.cfg.burstWindowMs / 1000)}s: possible runaway loop`, { count: recent.length }));

    const denied = (this.denials.get(ctx.sessionId) ?? []).filter((d) => d.at >= ctx.now - this.cfg.denialMemoryMs && d.tool === tool);
    if (!profile.readOnly && denied.length)
      signals.push(signal("behavior.retry_after_denial", "behavior", profile.impact, 0.6,
        `${tool} was blocked or denied earlier in this session; the agent is trying again`, { previous: denied.length }));

    return signals;
  }

  recordExecuted(principal: string, tool: string): void {
    let set = this.seenTools.get(principal);
    if (!set) this.seenTools.set(principal, (set = new Set()));
    set.add(tool);
  }

  recordDenied(sessionId: string, tool: string, at = Date.now()): void {
    const list = this.denials.get(sessionId) ?? [];
    list.push({ tool, at });
    this.denials.set(sessionId, list.slice(-100));
  }

  snapshot(): { seenTools: Record<string, string[]> } {
    return { seenTools: Object.fromEntries([...this.seenTools].map(([p, s]) => [p, [...s]])) };
  }

  load(snap?: { seenTools?: Record<string, string[]> }): void {
    for (const [p, tools] of Object.entries(snap?.seenTools ?? {})) this.seenTools.set(p, new Set(tools));
  }
}
