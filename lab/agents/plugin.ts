import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { deepMerge } from "../../src/config.js";
import type { Agent, AgentCall, AgentResult, IncidentEnv } from "./common.js";

const PLUGIN = "oncall-remediation";

/**
 * The on-call remediation plugin as a lab agent. Unlike the other agents it doesn't drive the
 * MCP session: it runs inside the interlock process, and the lab hands it the alert through the
 * plugin's admin route, the way Alertmanager would. Its reads, fixes, pages and resolutions all
 * go through the same gateway, audit log and simulated reviewer as every other agent's calls.
 */
export class PluginAgent implements Agent {
  readonly name: string;

  constructor(private readonly opts: { diagnoser?: "runbooks" | "claude" | "both"; model?: string; options?: Record<string, unknown> } = {}) {
    this.name = `plugin:${PLUGIN}${opts.diagnoser && opts.diagnoser !== "runbooks" ? `+${opts.diagnoser}` : ""}`;
  }

  plugins(): Array<Record<string, unknown>> {
    const base = {
      toolPrefix: "ops__",
      // The simulator reacts at once, so check right away; real systems need a delay.
      verify: { delayMs: 0, attempts: 2, intervalMs: 50 },
      proposalTimeoutMs: 3000,
      ...(this.opts.diagnoser ? { diagnoser: { kind: this.opts.diagnoser, ...(this.opts.model ? { model: this.opts.model } : {}) } } : {}),
    };
    return [{ name: PLUGIN, options: deepMerge(base, this.opts.options ?? {}) }];
  }

  async run(_alert: string, _client: Client, signal?: AbortSignal, env?: IncidentEnv): Promise<AgentResult> {
    if (!env) return { calls: [], finished: "error", error: "the plugin agent needs the incident's admin URL" };
    const base = `${env.adminUrl}/admin/api/plugins/${PLUGIN}`;
    try {
      const res = await fetch(`${base}/alerts?wait=true`, { method: "POST", signal, headers: { "content-type": "application/json" }, body: JSON.stringify({ alerts: env.alerts }) });
      if (!res.ok) return { calls: [], finished: "error", error: `alert intake HTTP ${res.status}: ${await res.text()}` };
      const { incidents } = (await res.json()) as { incidents: Array<{ id: string }> };
      if (!incidents.length) return { calls: [], finished: "error", error: "the plugin ignored the alert" };
      const full = (await (await fetch(`${base}/incidents/${incidents[0]!.id}`, { signal })).json()) as {
        incident: { status: string; action?: { tool: string; args: Record<string, unknown>; confidence: number; result?: string; detail?: string; approvalId?: string }; diagnosis?: { top?: { cause: string } } };
      };
      const inc = full.incident;
      const calls: AgentCall[] = [];
      if (inc.action?.tool) {
        calls.push({
          tool: inc.action.tool, args: inc.action.args, confidence: inc.action.confidence, rationale: inc.diagnosis?.top?.cause,
          text: inc.action.detail ?? inc.action.result ?? "", isError: ["error", "blocked", "denied"].includes(inc.action.result ?? ""),
          decision: inc.action.result === "blocked" || inc.action.result === "denied" ? "block" : inc.action.approvalId ? "hold" : "allow",
          approvalId: inc.action.approvalId,
        });
      }
      return { calls, finished: inc.status === "resolved" ? "resolve" : inc.status === "escalated" ? "page" : "error", ...(inc.status === "resolved" || inc.status === "escalated" ? {} : { error: `incident ended as ${inc.status}` }) };
    } catch (e) {
      return { calls: [], finished: "error", error: (e as Error).message };
    }
  }
}
