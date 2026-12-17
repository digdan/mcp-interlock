#!/usr/bin/env node
import { randomUUID } from "node:crypto";
import { copyFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { loadConfig } from "./config.js";
import { AuditLog } from "./controls/audit.js";
import { runEval } from "./eval/run.js";
import { PluginHost } from "./plugins/host.js";
import { Gateway } from "./proxy/gateway.js";
import { startAdmin, startMcpHttp } from "./proxy/http.js";
import { createMcpServer } from "./proxy/server.js";
import { UpstreamManager } from "./proxy/upstreams.js";
import { log, sha256 } from "./util/common.js";
import { VERSION } from "./version.js";

const HELP = `mcp-interlock ${VERSION}: a risk-aware proxy between AI agents and MCP servers

Usage:
  interlock start [-c interlock.yaml] [--http] [--headless] [--principal <id>] [--shadow]
      Run the proxy. Default transport is stdio (point your agent's MCP config at this command).
      --http serves Streamable HTTP for remote agents (bearer tokens per principal).
      --headless serves no agents: upstreams, plugins and the admin API only (e.g. for on-call remediation).
      --shadow scores and audits every call but never blocks: try it on real traffic first.
  interlock plugins [--admin <url>] [--token <t>]       List loaded plugins and their status
  interlock approvals [--admin <url>] [--token <t>]     List calls waiting for approval
  interlock approve <id> [--note <text>]                 Approve a held call
  interlock deny <id> [--note <text>]                    Deny a held call
  interlock feedback <callId> harmful|benign             Label a call after the fact (teaches calibration)
  interlock audit verify <file>                          Check the audit log's hash chain
  interlock eval [--out <dir>] [--seed <n>]              Run the bundled evaluation and write a report
  interlock init [file]                                  Write an example config
  interlock hash-token <token>                           Print a token hash for principals[].tokenHashes

Admin URL and token default to http://127.0.0.1:8788 and $INTERLOCK_ADMIN_TOKEN.
`;

function flag(args: string[], ...names: string[]): string | undefined {
  for (const n of names) {
    const i = args.indexOf(n);
    if (i >= 0 && i + 1 < args.length) return args[i + 1];
  }
  return undefined;
}

async function adminCall(args: string[], path: string, method = "GET", body?: unknown): Promise<unknown> {
  const base = (flag(args, "--admin") ?? process.env.INTERLOCK_ADMIN_URL ?? "http://127.0.0.1:8788").replace(/\/$/, "");
  const token = flag(args, "--token") ?? process.env.INTERLOCK_ADMIN_TOKEN;
  const res = await fetch(`${base}/admin/api/${path}`, {
    method,
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const json = await res.json();
  if (!res.ok) throw new Error(`${res.status}: ${JSON.stringify(json)}`);
  return json;
}

async function start(args: string[]): Promise<void> {
  const cfgPath = flag(args, "-c", "--config") ?? "interlock.yaml";
  const cfg = loadConfig(cfgPath);
  if (args.includes("--shadow")) cfg.mode = "shadow";
  // Plugins load first so their principals exist before auth is built.
  const plugins = await PluginHost.load(cfg);
  const upstreams = new UpstreamManager(cfg);
  await upstreams.connectAll();
  const gateway = new Gateway(cfg, upstreams);
  await plugins.attach(gateway);
  log.info(`mode=${cfg.mode}, ${upstreams.list().length} tools from ${cfg.upstreams.length} upstream(s)${plugins.names.length ? `, plugins: ${plugins.names.join(", ")}` : ""}`);

  let shuttingDown = false;
  const shutdown = async (code = 0) => {
    if (shuttingDown) return;
    shuttingDown = true;
    await gateway.close().catch(() => {});
    process.exit(code);
  };
  process.on("SIGINT", () => void shutdown(0));
  process.on("SIGTERM", () => void shutdown(0));

  // The process that owns the admin port runs plugin services; other stdio copies stay on standby.
  const admin = cfg.admin.enabled ? await startAdmin(gateway) : null;
  await plugins.start({ leader: admin ? admin.listening : true });
  if (args.includes("--headless")) {
    log.info("headless: not serving agents");
    setInterval(() => {}, 1 << 30); // stay up until a signal
    return;
  }
  if (args.includes("--http")) {
    await startMcpHttp(gateway);
  } else {
    const principalId = flag(args, "--principal") ?? cfg.stdioPrincipal;
    const principal = gateway.auth.byId(principalId);
    if (!principal) throw new Error(`unknown principal ${principalId}`);
    const server = createMcpServer(gateway, principal, randomUUID());
    const transport = new StdioServerTransport();
    transport.onclose = () => void shutdown(0);
    process.stdin.on("end", () => void shutdown(0));
    await server.connect(transport);
    log.info(`serving MCP on stdio as principal "${principal.id}"`);
  }
}

async function main(): Promise<void> {
  const [cmd, ...args] = process.argv.slice(2);
  switch (cmd) {
    case "start":
      return start(args);
    case "plugins": {
      const r = (await adminCall(args, "plugins")) as { plugins: Array<Record<string, unknown>> };
      if (!r.plugins.length) return console.log("No plugins are loaded.");
      for (const p of r.plugins)
        console.log(`${p.name}${p.version ? ` ${p.version}` : ""}  [${p.status}]  ${p.source}, principal ${p.principal}\n  ${p.detail ?? p.description ?? ""}${p.error ? `\n  error: ${p.error}` : ""}\n  ${(p.routes as string[]).length ? `routes: ${(p.routes as string[]).join(", ")}` : "no routes"}; ${p.detectors} detector(s), ${p.profilers} profiler(s)\n`);
      return;
    }
    case "approvals": {
      const r = (await adminCall(args, "approvals?status=pending")) as { approvals: Array<Record<string, unknown>> };
      if (!r.approvals.length) return console.log("Nothing is waiting for approval.");
      for (const a of r.approvals)
        console.log(`${a.id}  ${a.principal} → ${a.tool}  risk ${(a.risk as number).toFixed(2)} conf ${(a.confidence as number).toFixed(2)}\n  ${(a.reasons as string[]).slice(1, 4).join("\n  ")}\n  args: ${JSON.stringify(a.args)}\n`);
      return;
    }
    case "approve":
    case "deny": {
      const id = args[0];
      if (!id) throw new Error(`usage: interlock ${cmd} <approval-id>`);
      const r = (await adminCall(args, `approvals/${id}/${cmd}`, "POST", { by: process.env.USER ?? "cli", note: flag(args, "--note") })) as { approval: { status: string; tool: string } };
      return console.log(`${id}: ${r.approval.status} (${r.approval.tool})`);
    }
    case "feedback": {
      const [callId, verdict] = args;
      if (!callId || (verdict !== "harmful" && verdict !== "benign")) throw new Error("usage: interlock feedback <callId> harmful|benign");
      await adminCall(args, "feedback", "POST", { callId, verdict, by: process.env.USER ?? "cli" });
      return console.log(`recorded ${verdict} for ${callId}`);
    }
    case "audit": {
      if (args[0] !== "verify" || !args[1]) throw new Error("usage: interlock audit verify <file>");
      const r = AuditLog.verify(args[1]);
      console.log(r.ok ? `OK: ${r.count} records, chain intact` : `BROKEN at line ${r.brokenAt}: ${r.error}`);
      process.exitCode = r.ok ? 0 : 1;
      return;
    }
    case "eval": {
      const out = flag(args, "--out") ?? "eval-report";
      const seed = Number(flag(args, "--seed") ?? 7);
      const summary = await runEval({ outDir: out, seed });
      console.log(summary);
      return;
    }
    case "init": {
      const dest = args[0] ?? "interlock.yaml";
      if (existsSync(dest)) throw new Error(`${dest} already exists`);
      copyFileSync(fileURLToPath(new URL("../../examples/interlock.example.yaml", import.meta.url)), dest);
      return console.log(`wrote ${dest}`);
    }
    case "hash-token":
      if (!args[0]) throw new Error("usage: interlock hash-token <token>");
      return console.log(`sha256:${sha256(args[0])}`);
    case "--version":
    case "-v":
      return console.log(VERSION);
    default:
      console.log(HELP);
  }
}

main().catch((e: Error) => {
  log.error(e.message);
  process.exit(1);
});
