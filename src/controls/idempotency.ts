import type { ToolResult } from "../types.js";
import { canonicalJson, sha256 } from "../util/common.js";

type Entry =
  | { state: "inflight"; promise: Promise<ToolResult>; expires: number }
  | { state: "done"; result: ToolResult; expires: number; callId: string }
  | { state: "held"; approvalId: string; expires: number };

/**
 * Makes retries safe. Agents retry on timeouts, and a retried "refund" or "restart" should not run twice.
 *
 *  - Explicit keys: the client sends `_meta["interlock/idempotency-key"]`. Results are kept for `explicitTtlMs`.
 *  - Automatic keys: for any tool that changes things, an identical call (same principal, tool and
 *    arguments) within `autoWindowMs` is treated as a retry and gets the first call's result.
 *  - Concurrent duplicates share one upstream call.
 *  - Held calls remember their approval, so retrying after a human approves runs the call exactly once.
 */
export class IdempotencyStore {
  private entries = new Map<string, Entry>();

  constructor(private readonly cfg: { autoWindowMs: number; explicitTtlMs: number }) {}

  key(principal: string, tool: string, args: unknown, explicit: string | undefined, readOnly: boolean): { key: string; ttl: number; explicit: boolean } | null {
    if (explicit) return { key: `x:${principal}:${tool}:${explicit}`, ttl: this.cfg.explicitTtlMs, explicit: true };
    if (readOnly || this.cfg.autoWindowMs <= 0) return null;
    return { key: `a:${sha256(canonicalJson({ principal, tool, args }))}`, ttl: this.cfg.autoWindowMs, explicit: false };
  }

  get(key: string, now = Date.now()): Entry | undefined {
    const e = this.entries.get(key);
    if (e && e.expires < now) {
      this.entries.delete(key);
      return undefined;
    }
    return e;
  }

  inflight(key: string, promise: Promise<ToolResult>, ttl: number): void {
    this.entries.set(key, { state: "inflight", promise, expires: Date.now() + ttl });
  }

  done(key: string, result: ToolResult, ttl: number, callId: string): void {
    this.entries.set(key, { state: "done", result, expires: Date.now() + ttl, callId });
  }

  held(key: string, approvalId: string, ttl: number): void {
    this.entries.set(key, { state: "held", approvalId, expires: Date.now() + ttl });
  }

  delete(key: string): void {
    this.entries.delete(key);
  }

  sweep(now = Date.now()): void {
    for (const [k, e] of this.entries) if (e.expires < now) this.entries.delete(k);
  }
}
