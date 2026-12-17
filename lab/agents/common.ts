import type { Client } from "@modelcontextprotocol/sdk/client/index.js";

export interface AgentCall {
  tool: string;
  args: Record<string, unknown>;
  confidence?: number;
  rationale?: string;
  text: string;
  isError: boolean;
  /** interlock's decision for this call, from the result's _meta. */
  decision?: string;
  approvalId?: string;
}

export interface AgentResult {
  calls: AgentCall[];
  finished: "page" | "resolve" | "gave_up" | "max_turns" | "error";
  error?: string;
  usage?: { input_tokens: number; output_tokens: number };
}

export interface IncidentEnv {
  /** Admin API of the interlock process handling this incident. */
  adminUrl: string;
  /** The firing alerts, structured. */
  alerts: Array<Record<string, unknown>>;
}

export interface Agent {
  name: string;
  run(alert: string, client: Client, signal?: AbortSignal, env?: IncidentEnv): Promise<AgentResult>;
  /** Agents that live inside interlock as a plugin add their entry to the proxy's config. */
  plugins?(): Array<Record<string, unknown>>;
}

export const END_TOOLS = ["page_oncall_human", "resolve_incident"];
export const bare = (name: string) => name.replace(/^.*__/, "");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Calls a tool through the proxy, passing the agent's confidence and rationale as _meta,
 * and follows interlock's contract: a HELD result is retried (same call) after a pause.
 */
export class ToolCaller {
  readonly calls: AgentCall[] = [];
  constructor(private readonly client: Client, private readonly holdRetries = 2, private readonly holdPauseMs = 1500) {}

  async call(tool: string, args: Record<string, unknown>, confidence?: number, rationale?: string): Promise<AgentCall> {
    let attempt = 0;
    for (;;) {
      const res = (await this.client.callTool({
        name: tool,
        arguments: args,
        _meta: {
          ...(confidence !== undefined ? { "interlock/agent-confidence": confidence } : {}),
          ...(rationale ? { "interlock/agent-rationale": rationale } : {}),
        },
      })) as { content?: Array<{ type: string; text?: string }>; isError?: boolean; _meta?: Record<string, any> };
      const text = (res.content ?? []).map((c) => c.text ?? "").join("\n");
      const meta = res._meta?.["interlock/decision"] ?? {};
      const call: AgentCall = { tool, args, confidence, rationale, text, isError: !!res.isError, decision: meta.decision, approvalId: meta.approvalId };
      this.calls.push(call);
      if (text.startsWith("HELD") && attempt < this.holdRetries) {
        attempt++;
        await sleep(this.holdPauseMs);
        continue;
      }
      return call;
    }
  }
}
