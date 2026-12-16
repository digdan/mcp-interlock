import type { RateLimitConfig } from "../config.js";
import { globMatch, parseDuration } from "../util/common.js";

interface Bucket { tokens: number; updated: number }
type Rule = RateLimitConfig & { perMs: number; key: string };

/** Token buckets per (rule, principal[, tool]). */
export class RateLimiter {
  private buckets = new Map<string, Bucket>();
  private readonly rules: Rule[];

  constructor(rules: RateLimitConfig[]) {
    this.rules = rules.map((r, i) => ({ ...r, perMs: parseDuration(r.per), key: r.id ?? `rule${i}` }));
  }

  check(principal: string, tool: string, now = Date.now()): { ok: true } | { ok: false; retryAfterMs: number; rule: string } {
    const hits: Array<{ key: string; bucket: Bucket; rule: Rule }> = [];
    for (const rule of this.rules) {
      if (rule.match && !globMatch(rule.match, tool)) continue;
      if (rule.principal && !globMatch(rule.principal, principal)) continue;
      const key = `${rule.key}|${principal}${rule.scope === "tool" ? `|${tool}` : ""}`;
      const rate = rule.limit / rule.perMs;
      const b = this.buckets.get(key) ?? { tokens: rule.limit, updated: now };
      b.tokens = Math.min(rule.limit, b.tokens + (now - b.updated) * rate);
      b.updated = now;
      this.buckets.set(key, b);
      if (b.tokens < 1) return { ok: false, retryAfterMs: Math.ceil((1 - b.tokens) / rate), rule: rule.key };
      hits.push({ key, bucket: b, rule });
    }
    for (const h of hits) h.bucket.tokens -= 1; // only spend when every rule passes
    return { ok: true };
  }
}
