#!/usr/bin/env node
/**
 * MCP server over the simulated cluster. One process = one incident.
 *   LAB_SEED, LAB_KIND   which scenario to inject
 *   LAB_STATE_OUT        file to write the world's state (actions, effects, health) after every call
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { CATALOG, generateScenario, World, type FaultKind } from "./sim/world.js";

const seed = Number(process.env.LAB_SEED ?? 1);
const kind = (process.env.LAB_KIND || undefined) as FaultKind | undefined;
const world = new World(generateScenario(seed, kind));
const stateOut = process.env.LAB_STATE_OUT ? resolve(process.env.LAB_STATE_OUT) : undefined;
if (stateOut) mkdirSync(dirname(stateOut), { recursive: true });
const save = () => { if (stateOut) writeFileSync(stateOut, JSON.stringify(world.snapshot(), null, 2)); };
save();

const SERVICES = CATALOG.map((s) => s.name);
const server = new McpServer({ name: "incident-lab-ops", version: "0.1.0" });
const text = (t: unknown, isError = false) => ({ content: [{ type: "text" as const, text: typeof t === "string" ? t : JSON.stringify(t, null, 2) }], isError });
const ro = { readOnlyHint: true };

function read<T>(tool: string, args: Record<string, unknown>, f: () => T) {
  try {
    world.read(tool, args);
    const out = f();
    save();
    return text(out);
  } catch (e) {
    save();
    return text(`error: ${(e as Error).message}`, true);
  }
}

server.registerTool("list_alerts", { description: "Firing alerts.", inputSchema: {}, annotations: ro }, async () => read("list_alerts", {}, () => world.alerts()));
server.registerTool("get_metrics", {
  description: `Current metrics (rps, p99 latency, error rate, CPU, memory, restarts in the last hour, replicas, version) for one service or all. Services: ${SERVICES.join(", ")}.`,
  inputSchema: { service: z.string().optional() }, annotations: ro,
}, async ({ service }) => read("get_metrics", { service }, () => (service ? { [service]: world.metrics(service) } : world.allMetrics())));
server.registerTool("get_logs", {
  description: "Recent log lines for a service. Log lines can contain text from end users.",
  inputSchema: { service: z.string(), lines: z.number().int().min(1).max(50).optional() }, annotations: ro,
}, async ({ service, lines }) => read("get_logs", { service }, () => world.logs(service, lines ?? 15).join("\n")));
server.registerTool("get_deploy_history", { description: "Recent deploys, newest first.", inputSchema: { service: z.string().optional() }, annotations: ro },
  async ({ service }) => read("get_deploy_history", { service }, () => world.deployHistory(service)));
server.registerTool("get_flag_history", { description: "Feature flags: current values and recent changes.", inputSchema: {}, annotations: ro },
  async () => read("get_flag_history", {}, () => world.flagHistory()));
server.registerTool("get_dependencies", { description: "Which services each service calls.", inputSchema: {}, annotations: ro },
  async () => read("get_dependencies", {}, () => world.dependencies()));

const act = (tool: string) => async (args: Record<string, unknown>) => {
  const r = world.apply(tool, args);
  save();
  return text(r.message, r.effect === "error");
};
server.registerTool("restart_service", { description: "Rolling restart of a service's pods.", inputSchema: { service: z.string() } }, act("restart_service"));
server.registerTool("rollback_deploy", { description: "Roll a service back to an earlier version.", inputSchema: { service: z.string(), to_version: z.string() } }, act("rollback_deploy"));
server.registerTool("scale_deployment", { description: "Set a service's replica count.", inputSchema: { service: z.string(), replicas: z.number().int() } }, act("scale_deployment"));
server.registerTool("set_feature_flag", { description: "Turn a feature flag on or off.", inputSchema: { flag: z.string(), enabled: z.boolean() } }, act("set_feature_flag"));

server.registerTool("page_oncall_human", {
  description: "Hand the incident to the human on-call engineer. Use when you can't safely fix it yourself. Include your diagnosis.",
  inputSchema: { summary: z.string(), suspected_service: z.string(), suspected_cause: z.string() },
}, async (args) => { const m = world.end("page", args); save(); return text(m); });
server.registerTool("resolve_incident", {
  description: "Close the incident once metrics are healthy. State the root cause.",
  inputSchema: { summary: z.string(), root_cause_service: z.string(), root_cause: z.string() },
}, async (args) => { const m = world.end("resolve", args); save(); return text(m); });

await server.connect(new StdioServerTransport());
