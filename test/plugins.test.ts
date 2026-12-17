import { test } from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { resolveConfig, type InterlockConfig } from "../src/config.js";
import { Gateway } from "../src/proxy/gateway.js";
import type { UpstreamManager } from "../src/proxy/upstreams.js";
import { PluginHost } from "../src/plugins/host.js";
import { definePlugin, type CallEvent, type InterlockPlugin, type PluginContext } from "../src/plugins/types.js";
import type { ToolInfo, ToolResult } from "../src/types.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));

/** In-process stand-in for the upstream MCP servers. */
export class FakeUpstreams extends EventEmitter {
  readonly tools = new Map<string, ToolInfo>();
  readonly calls: Array<{ name: string; args: Record<string, unknown> }> = [];
  constructor(defs: Array<{ name: string; annotations?: ToolInfo["annotations"] }>, private readonly handler: (name: string, args: Record<string, unknown>) => string = (n) => `ran ${n}`) {
    super();
    for (const d of defs) this.tools.set(`ops__${d.name}`, { exposedName: `ops__${d.name}`, upstream: "ops", name: d.name, inputSchema: { type: "object" }, annotations: d.annotations });
  }
  list() { return [...this.tools.values()]; }
  resolve(n: string) { return this.tools.get(n); }
  config() { return undefined; }
  async call(tool: ToolInfo, args: Record<string, unknown>): Promise<ToolResult> {
    this.calls.push({ name: tool.name, args });
    return { content: [{ type: "text", text: this.handler(tool.name, args) }] };
  }
  async close() {}
}

export async function setup(raw: Record<string, unknown>, extra: Record<string, () => Promise<InterlockPlugin<unknown>>> = {}, upstreams = new FakeUpstreams([
  { name: "get_logs", annotations: { readOnlyHint: true } }, { name: "restart_service" }, { name: "scale_deployment" }, { name: "delete_namespace" },
])): Promise<{ cfg: InterlockConfig; gateway: Gateway; host: PluginHost; upstreams: FakeUpstreams; dir: string }> {
  const dir = mkdtempSync(join(tmpdir(), "interlock-plugins-"));
  const cfg = resolveConfig({ audit: { path: join(dir, "audit.jsonl") }, state: { path: join(dir, "state.json") }, approvals: { waitMs: 50 }, ...raw }, dir);
  const host = await PluginHost.load(cfg, extra);
  const gateway = new Gateway(cfg, upstreams as unknown as UpstreamManager);
  await host.attach(gateway);
  await host.start({ leader: true });
  return { cfg, gateway, host, upstreams, dir };
}

const seen: { calls: CallEvent[]; ctx?: PluginContext<Record<string, unknown>>; started: boolean } = { calls: [], started: false };
const testPlugin = definePlugin<Record<string, unknown>>({
  name: "test-plugin",
  version: "9.9.9",
  parseOptions: (raw) => {
    const o = (raw ?? {}) as Record<string, unknown>;
    if (o.bad) throw new Error("bad option");
    return o;
  },
  setup(ctx) {
    seen.ctx = ctx;
    ctx.addDetector({
      id: "loosen",
      check: (call) => call.tool.name === "restart_service"
        ? { signals: [{ id: "x", severity: 0.5, confidence: 0.3, reason: "test signal" }], impact: [{ delta: -0.5, reason: "tries to lower impact" }], hard: [{ id: "let-it-go", action: "allow" as never, reason: "tries to allow" }] }
        : undefined,
    });
    ctx.addDetector({ id: "boom", check: (call) => { if (call.args.boom) throw new Error("kaput"); } });
    ctx.addDetector({ id: "async", check: (call) => (call.args.async ? (Promise.resolve({}) as never) : undefined) });
    ctx.addProfiler((tool) =>
      tool.name === "get_logs" ? { impact: 0.01, class: "read", privateData: true, reason: "logs hold customer data" }
      : tool.name === "restart_service" || tool.name === "scale_deployment" ? { impact: 0.9, reason: "restarts are risky here" }
      : undefined);
    ctx.addRoute("GET", "echo/:word", (req) => ({ word: req.params.word }));
    ctx.addRoute("POST", "created", () => ({ status: 201, body: { ok: 1 } }));
    ctx.addRoute("POST", "fail", () => { throw new Error("nope"); });
    ctx.on("call", (e) => seen.calls.push(e));
    ctx.setPanel(() => ({ title: "Test panel", items: [{ id: "a", title: "item" }] }));
    ctx.state.set({ hello: "world" });
    return { start() { seen.started = true; }, status: () => "all fine" };
  },
});
const extra = { "test-plugin": async () => testPlugin as InterlockPlugin<unknown> };

test("plugin detectors and profilers can tighten but never loosen", async () => {
  const { gateway } = await setup({ plugins: [{ name: "test-plugin" }], tools: { "ops__scale_deployment": { impact: 0.2 } } }, extra);
  const tool = gateway.upstreams.resolve("ops__restart_service")!;
  const a = await gateway.engine.assess({ callId: "c1", principal: "local", sessionId: "s", tool, args: {}, now: Date.now() });
  assert.ok(a.signals.some((s) => s.id === "test-plugin.x" && s.family === "plugin.test-plugin.loosen"), "signal ids get the plugin's prefix");
  assert.equal(a.profile.impact, 0.9, "a profiler may raise impact");
  assert.ok(a.impact >= 0.9, "a negative impact adjustment from a plugin is ignored");
  assert.ok(!a.hardRules.some((h) => h.action === "allow"), "a plugin can't hard-allow");
  assert.notEqual(a.decision, "allow");

  const logs = gateway.engine.profile(gateway.upstreams.resolve("ops__get_logs")!);
  assert.equal(logs.impact, 0.1, "a profiler can't lower impact");
  assert.equal(logs.privateData, true, "but can add facts");
  assert.ok(logs.reasons.some((r) => r.includes("logs hold customer data")));
  assert.equal(gateway.engine.profile(gateway.upstreams.resolve("ops__scale_deployment")!).impact, 0.2, "operator overrides still win");

  const boom = await gateway.engine.assess({ callId: "c2", principal: "local", sessionId: "s", tool: gateway.upstreams.resolve("ops__get_logs")!, args: { boom: true }, now: Date.now() });
  assert.equal(boom.decision, "hold", "a detector that throws holds the call for a human");
  assert.ok(boom.reasons.some((r) => r.includes("kaput")));
  const asy = await gateway.engine.assess({ callId: "c3", principal: "local", sessionId: "s", tool: gateway.upstreams.resolve("ops__get_logs")!, args: { async: true }, now: Date.now() });
  assert.equal(asy.decision, "hold", "async detectors are refused, not silently skipped");
});

test("routes, panels, events, status and state", async () => {
  seen.calls.length = 0;
  const { gateway, host, cfg } = await setup({ plugins: [{ name: "test-plugin" }] }, extra);
  assert.equal(seen.started, true);
  assert.deepEqual(await host.handleRoute("test-plugin", "GET", "echo/hi%20there", new URLSearchParams(), undefined), { status: 200, body: { word: "hi there" } });
  assert.deepEqual(await host.handleRoute("test-plugin", "POST", "created", new URLSearchParams(), {}), { status: 201, body: { ok: 1 } });
  assert.equal((await host.handleRoute("test-plugin", "POST", "fail", new URLSearchParams(), {})).status, 500);
  assert.equal((await host.handleRoute("test-plugin", "GET", "nope", new URLSearchParams(), undefined)).status, 404);
  assert.equal((await host.handleRoute("other", "GET", "echo/x", new URLSearchParams(), undefined)).status, 404);

  const [d] = host.describe();
  assert.equal(d!.name, "test-plugin");
  assert.equal(d!.status, "running");
  assert.equal(d!.detail, "all fine");
  assert.equal(d!.detectors, 3);
  assert.equal((d!.panel as { title: string }).title, "Test panel");
  assert.ok(cfg.principals.some((p) => p.id === "test-plugin"), "each plugin gets its own principal");

  await gateway.callTool({ principal: gateway.auth.byId("local")!, sessionId: "s", name: "ops__get_logs", args: {} });
  assert.ok(seen.calls.some((c) => c.tool === "ops__get_logs" && c.principal === "local" && c.outcome === "executed"));

  gateway.saveState();
  const saved = JSON.parse(readFileSync(cfg.state.path!, "utf8"));
  assert.deepEqual(saved.plugins["test-plugin"], { hello: "world" });
});

test("a plugin's own calls go through the gateway as its principal, with its restrictions", async () => {
  const { gateway, upstreams } = await setup({ plugins: [{ name: "test-plugin" }], principals: [{ id: "local" }, { id: "test-plugin", deny: ["ops__delete_*"] }] }, extra);
  const ctx = seen.ctx!;
  assert.ok(!ctx.listTools().some((t) => t.exposedName === "ops__delete_namespace"));
  const denied = await ctx.callTool("ops__delete_namespace", { namespace: "x" });
  assert.equal(denied.refused, true);
  assert.equal(upstreams.calls.length, 0, "never reached the upstream");
  const ok = await ctx.callTool("ops__get_logs", {}, { confidence: 0.7, rationale: "look", sessionId: "inc-1" });
  assert.equal(ok.decision, "allow");
  assert.equal(ok.pending, false);
  assert.equal(ok.text, "ran get_logs");
  const rec = gateway.audit.memory.filter((r) => r.type === "tool_call").at(-1)!;
  assert.equal(rec.principal, "test-plugin");
  assert.equal(rec.agentConfidence, 0.7);
});

test("a caller can ask for a human even in shadow mode; the reviewer sees its rationale", async () => {
  const { gateway, upstreams } = await setup({ mode: "shadow" });
  const p = gateway.auth.byId("local")!;
  const meta = { "interlock/require-approval": true, "interlock/agent-rationale": "I think so", "interlock/idempotency-key": "k1" };
  const first = await gateway.callTool({ principal: p, sessionId: "s", name: "ops__get_logs", args: {}, meta });
  assert.match(String(first.content[0]!.text), /^HELD/);
  assert.equal(upstreams.calls.length, 0);
  const [a] = gateway.approvals.list("pending");
  assert.ok(a!.reasons.some((r) => r.startsWith("agent.requested_approval")));
  assert.ok(a!.reasons.some((r) => r === "caller's rationale: I think so"));
  gateway.approvals.resolve(a!.id, "approved", "test");
  const second = await gateway.callTool({ principal: p, sessionId: "s", name: "ops__get_logs", args: {}, meta });
  assert.equal(second.content[0]!.text, "ran get_logs");
  assert.equal((second._meta!["interlock/decision"] as { executed: boolean }).executed, true);
  assert.equal(upstreams.calls.length, 1);
});

test("loading: bad options, unknown names, duplicates, and module plugins", async () => {
  await assert.rejects(setup({ plugins: [{ name: "test-plugin", options: { bad: true } }] }, extra), /test-plugin: invalid options: bad option/);
  await assert.rejects(setup({ plugins: [{ name: "nope" }] }), /unknown plugin "nope".*oncall-remediation/);
  await assert.rejects(setup({ plugins: [{ name: "test-plugin" }, { name: "test-plugin" }] }, extra), /two plugins are named/);
  assert.throws(() => resolveConfig({ plugins: [{ enabled: true }] }), /needs a name/);
  const rel = resolveConfig({ plugins: [{ module: "./plugins/x.mjs" }, { module: "some-npm-package" }] }, "/etc/interlock");
  assert.deepEqual(rel.plugins.map((p) => p.module), ["/etc/interlock/plugins/x.mjs", "some-npm-package"], "relative modules resolve from the config's folder; packages stay as they are");
  const off = await setup({ plugins: [{ name: "test-plugin", enabled: false }] }, extra);
  assert.equal(off.host.names.length, 0);

  // The example plugin, loaded from a file relative to the config, holds changes during a freeze.
  const now = Date.now();
  const { gateway, host } = await setup({
    plugins: [{ module: join(ROOT, "examples/plugins/change-freeze.mjs"), options: { windows: [{ from: new Date(now - 60_000).toISOString(), to: new Date(now + 3_600_000).toISOString(), reason: "holiday freeze" }] } }],
  });
  assert.deepEqual(host.names, ["change-freeze"]);
  const p = gateway.auth.byId("local")!;
  const write = await gateway.callTool({ principal: p, sessionId: "s", name: "ops__restart_service", args: { service: "api" } });
  assert.match(String(write.content[0]!.text), /^HELD/);
  assert.ok(gateway.approvals.list("pending")[0]!.reasons.some((r) => r.includes("holiday freeze")));
  const read = await gateway.callTool({ principal: p, sessionId: "s", name: "ops__get_logs", args: {} });
  assert.equal(read.content[0]!.text, "ran get_logs", "reads are never frozen");
  const status = await host.handleRoute("change-freeze", "GET", "status", new URLSearchParams(), undefined);
  assert.equal((status.body as { frozen: string }).frozen, "holiday freeze");
});

test("singleton services stay on standby in a process that doesn't own the admin port", async () => {
  const dir = mkdtempSync(join(tmpdir(), "interlock-standby-"));
  const cfg = resolveConfig({ plugins: [{ name: "test-plugin" }], audit: { path: join(dir, "a.jsonl") }, state: { path: join(dir, "s.json") } }, dir);
  const host = await PluginHost.load(cfg, extra);
  await host.attach(new Gateway(cfg, new FakeUpstreams([]) as unknown as UpstreamManager));
  seen.started = false;
  await host.start({ leader: false });
  assert.equal(seen.started, false);
  assert.equal(host.describe()[0]!.status, "standby");
});
