import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawn, type ChildProcess } from "node:child_process";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "interlock-http-"));
const port = 20000 + Math.floor(Math.random() * 20000);
const adminPort = port + 1;
const url = `http://127.0.0.1:${port}/mcp`;
let proc: ChildProcess;

writeFileSync(join(dir, "interlock.yaml"), `
upstreams:
  - name: ops
    transport: stdio
    command: ${JSON.stringify(process.execPath)}
    args: [${JSON.stringify(join(ROOT, "dist/demo/ops-server.js"))}]
principals:
  - id: reader
    tokens: ["reader-token"]
    allow: ["ops__get_*", "ops__read_*"]
  - id: operator
    tokens: ["operator-token"]
http: { port: ${port} }
admin: { port: ${adminPort}, token: admin-secret }
audit: { path: ${JSON.stringify(join(dir, "audit.jsonl"))} }
state: { path: ${JSON.stringify(join(dir, "state.json"))} }
`);

async function waitUp() {
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch(`http://127.0.0.1:${port}/healthz`)).ok) return; } catch { /* not yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("proxy did not start");
}

const connect = async (token: string) => {
  const c = new Client({ name: "http-test", version: "0" });
  await c.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { authorization: `Bearer ${token}` } } }));
  return c;
};

before(async () => {
  proc = spawn(process.execPath, [join(ROOT, "dist/src/cli.js"), "start", "--http", "-c", join(dir, "interlock.yaml")], { env: { ...process.env, INTERLOCK_LOG: "error" }, stdio: "ignore" });
  await waitUp();
});
after(() => { proc?.kill(); });

test("rejects requests without a valid token", async () => {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) });
  assert.equal(res.status, 401);
});

test("each principal sees only its allowed tools", async () => {
  const reader = await connect("reader-token");
  const op = await connect("operator-token");
  const r = (await reader.listTools()).tools.map((t) => t.name);
  const o = (await op.listTools()).tools.map((t) => t.name);
  assert.ok(r.every((n) => /^ops__(get|read)_/.test(n)));
  assert.equal(o.length, 9);
  const denied = await reader.callTool({ name: "ops__run_shell", arguments: { command: "ls" } });
  assert.match((denied.content as any)[0].text, /Not permitted/);
  const ok = await op.callTool({ name: "ops__run_shell", arguments: { command: "kubectl get pods -n staging" } });
  assert.match((ok.content as any)[0].text, /simulated/);
  await reader.close();
  await op.close();
});

test("admin API requires its token", async () => {
  assert.equal((await fetch(`http://127.0.0.1:${adminPort}/admin/api/approvals`)).status, 401);
  assert.equal((await fetch(`http://127.0.0.1:${adminPort}/admin/api/approvals`, { headers: { authorization: "Bearer admin-secret" } })).status, 200);
  assert.equal((await fetch(`http://127.0.0.1:${adminPort}/admin`)).status, 200);
});
