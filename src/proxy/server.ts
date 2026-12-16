import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import type { Principal } from "../controls/auth.js";
import { VERSION } from "../version.js";
import type { Gateway } from "./gateway.js";

const INSTRUCTIONS =
  "Tool calls pass through mcp-interlock, which may allow, hold for human approval, or block them. " +
  "A HELD result means nothing ran yet: tell the user, and retry the identical call after approval. " +
  "A BLOCKED or DENIED result means do not retry; ask the user how to proceed.";

/** The MCP server the agent talks to. One per downstream session. */
export function createMcpServer(gateway: Gateway, principal: Principal, fallbackSessionId: string): Server {
  const server = new Server(
    { name: gateway.cfg.server.name, version: VERSION },
    { capabilities: { tools: { listChanged: true } }, instructions: INSTRUCTIONS },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: gateway.listTools(principal) as never }));

  server.setRequestHandler(CallToolRequestSchema, async (req, extra) => {
    const elicit = server.getClientCapabilities()?.elicitation
      ? async (message: string): Promise<"approved" | "denied" | null> => {
          const r = await server.elicitInput({
            message,
            requestedSchema: {
              type: "object",
              properties: { decision: { type: "string", title: "Decision", enum: ["approve", "deny"] } },
              required: ["decision"],
            },
          });
          if (r.action === "decline") return "denied";
          if (r.action !== "accept") return null;
          return r.content?.decision === "approve" ? "approved" : "denied";
        }
      : undefined;

    const result = await gateway.callTool({
      principal,
      sessionId: extra.sessionId ?? fallbackSessionId,
      name: req.params.name,
      args: (req.params.arguments ?? {}) as Record<string, unknown>,
      meta: req.params._meta as Record<string, unknown> | undefined,
      elicit,
      signal: extra.signal,
    });
    return result as never;
  });

  const onChange = () => void server.sendToolListChanged().catch(() => {});
  gateway.on("toolsChanged", onChange);
  server.onclose = () => gateway.off("toolsChanged", onChange);
  return server;
}
