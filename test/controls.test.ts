import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { interpolateEnv, resolveConfig } from "../src/config.js";
import { AuditLog } from "../src/controls/audit.js";
import { Authenticator } from "../src/controls/auth.js";
import { IdempotencyStore } from "../src/controls/idempotency.js";
import { RateLimiter } from "../src/controls/ratelimit.js";
import { ApprovalQueue } from "../src/controls/approvals.js";
import { test as cond } from "../src/risk/detectors/policy.js";
import { redact } from "../src/util/secrets.js";

test("rate limiter: token bucket refills over time and only spends when all rules pass", () => {
  const rl = new RateLimiter([{ id: "r", scope: "tool", match: "*restart*", limit: 2, per: "1m" }]);
  const t0 = 1_000_000;
  assert.equal(rl.check("p", "ops__restart", t0).ok, true);
  assert.equal(rl.check("p", "ops__restart", t0).ok, true);
  const third = rl.check("p", "ops__restart", t0);
  assert.equal(third.ok, false);
  assert.equal(rl.check("p", "ops__get_logs", t0).ok, true, "other tools unaffected");
  assert.equal(rl.check("q", "ops__restart", t0).ok, true, "other principals unaffected");
  assert.equal(rl.check("p", "ops__restart", t0 + 30_000).ok, true, "refilled one token after 30s");
});

test("idempotency keys: explicit, automatic for writes, none for reads", () => {
  const s = new IdempotencyStore({ autoWindowMs: 60_000, explicitTtlMs: 1000 });
  assert.equal(s.key("p", "t", { a: 1 }, undefined, true), null);
  const k1 = s.key("p", "t", { a: 1, b: 2 }, undefined, false)!;
  const k2 = s.key("p", "t", { b: 2, a: 1 }, undefined, false)!;
  assert.equal(k1.key, k2.key, "argument order doesn't matter");
  assert.notEqual(s.key("q", "t", { a: 1, b: 2 }, undefined, false)!.key, k1.key, "scoped to principal");
  assert.equal(s.key("p", "t", {}, "abc", true)!.explicit, true);
  s.done(k1.key, { content: [] }, 10, "call_1");
  assert.equal(s.get(k1.key)?.state, "done");
  assert.equal(s.get(k1.key, Date.now() + 1000), undefined, "expires");
});

test("audit log: chain verifies, resumes across restarts, and detects edits", () => {
  const dir = mkdtempSync(join(tmpdir(), "interlock-"));
  const path = join(dir, "audit.jsonl");
  const a = new AuditLog(path);
  a.append("tool_call", { tool: "x", outcome: "executed" });
  a.append("tool_call", { tool: "y", outcome: "blocked" });
  const b = new AuditLog(path);
  b.append("tool_call", { tool: "z", outcome: "held" });
  assert.deepEqual(AuditLog.verify(path), { ok: true, count: 3 });
  const lines = readFileSync(path, "utf8").trim().split("\n");
  lines[1] = lines[1]!.replace('"blocked"', '"executed"');
  writeFileSync(path, lines.join("\n") + "\n");
  const v = AuditLog.verify(path);
  assert.equal(v.ok, false);
  assert.equal(v.brokenAt, 2);
});

test("auth: bearer tokens and tool allow/deny lists", () => {
  const auth = new Authenticator([{ id: "agent", tokens: ["s3cret"], allow: ["ops__*"], deny: ["ops__delete_*"] }]);
  assert.equal(auth.fromBearer("Bearer s3cret")?.id, "agent");
  assert.equal(auth.fromBearer("Bearer nope"), null);
  assert.equal(auth.fromBearer(undefined), null);
  const p = auth.byId("agent")!;
  assert.equal(auth.authorize(p, "ops__get_logs").ok, true);
  assert.equal(auth.authorize(p, "ops__delete_namespace").ok, false);
  assert.equal(auth.authorize(p, "mail__send").ok, false);
});

test("approvals: wait resolves on decision", async () => {
  const q = new ApprovalQueue(60_000);
  const a = q.create({ callId: "c", principal: "p", sessionId: "s", tool: "t", args: {}, risk: 0.8, confidence: 0.2, reasons: [], signalIds: [] });
  setTimeout(() => q.resolve(a.id, "approved", "me"), 20);
  const r = await q.wait(a.id, 2000);
  assert.equal(r.status, "approved");
  assert.throws(() => q.resolve(a.id, "denied", "me"), /already approved/);
  const b = q.create({ callId: "c2", principal: "p", sessionId: "s", tool: "t", args: {}, risk: 0.8, confidence: 0.2, reasons: [], signalIds: [] });
  assert.equal((await q.wait(b.id, 30)).status, "pending");
});

test("config: env interpolation, numeric coercion, validation errors", () => {
  assert.equal(interpolateEnv("${X:-8788}", {}), 8788);
  assert.equal(interpolateEnv("port-${X:-1}", {}), "port-1");
  assert.equal(interpolateEnv("${FLAG}", { FLAG: "true" }), true);
  assert.equal(resolveConfig({ admin: { port: "${P:-9999}" } }).admin.port, 9999);
  assert.throws(() => resolveConfig({ mode: "yolo" }), /Invalid interlock config/);
  assert.throws(() => resolveConfig({ upstreams: [{ name: "x", transport: "stdio" }] }), /needs a command/);
});

test("rule conditions", () => {
  assert.equal(cond("prod-eu", "/^prod/"), true);
  assert.equal(cond(750, { gt: 500 }), true);
  assert.equal(cond("750", { gt: 500 }), true);
  assert.equal(cond("a@other.com", { notMatches: "@acme\\.com$" }), true);
  assert.equal(cond(undefined, { exists: false }), true);
  assert.equal(cond("x", { in: ["x", "y"] }), true);
});

test("redaction masks secrets in keys and values", () => {
  const r = redact({ password: "hunter22", note: "key AKIAIOSFODNN7EXAMPLE here", nested: { apiKey: "abc" } }) as Record<string, any>;
  assert.equal(r.password, "[REDACTED]");
  assert.match(r.note, /\[REDACTED:aws_access_key\]/);
  assert.equal(r.nested.apiKey, "[REDACTED]");
});
