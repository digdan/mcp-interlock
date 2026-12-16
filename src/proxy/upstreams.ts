import { EventEmitter } from "node:events";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { ToolListChangedNotificationSchema } from "@modelcontextprotocol/sdk/types.js";
import type { InterlockConfig, UpstreamConfig } from "../config.js";
import type { ToolInfo, ToolResult } from "../types.js";
import { log } from "../util/common.js";
import { VERSION } from "../version.js";

/**
 * Connections to the real MCP servers. Credentials live here: stdio servers get only the
 * environment the config gives them, HTTP servers get injected headers. The agent sees neither.
 */
export class UpstreamManager extends EventEmitter {
  private clients = new Map<string, { cfg: UpstreamConfig; client: Client }>();
  private tools = new Map<string, ToolInfo>();

  constructor(private readonly cfg: InterlockConfig) {
    super();
  }

  async connectAll(): Promise<void> {
    await Promise.all(this.cfg.upstreams.map((u) => this.connect(u)));
  }

  private async connect(u: UpstreamConfig): Promise<void> {
    const client = new Client({ name: this.cfg.server.name, version: VERSION }, { capabilities: {} });
    const transport =
      u.transport === "stdio"
        ? new StdioClientTransport({ command: u.command!, args: u.args ?? [], env: { ...getDefaultEnvironment(), ...(u.env ?? {}) }, cwd: u.cwd, stderr: "inherit" })
        : new StreamableHTTPClientTransport(new URL(u.url!), { requestInit: { headers: u.headers ?? {} } });
    await client.connect(transport);
    client.setNotificationHandler(ToolListChangedNotificationSchema, async () => {
      await this.refresh(u.name);
      this.emit("toolsChanged");
    });
    this.clients.set(u.name, { cfg: u, client });
    await this.refresh(u.name);
    log.info(`connected upstream ${u.name} (${u.transport}): ${[...this.tools.values()].filter((t) => t.upstream === u.name).length} tools`);
  }

  async refresh(name: string): Promise<void> {
    const entry = this.clients.get(name);
    if (!entry) return;
    for (const [k, t] of this.tools) if (t.upstream === name) this.tools.delete(k);
    let cursor: string | undefined;
    do {
      const page = await entry.client.listTools(cursor ? { cursor } : undefined);
      for (const t of page.tools) {
        const exposedName = this.cfg.server.namespaceTools ? `${name}${this.cfg.server.separator}${t.name}` : t.name;
        if (this.tools.has(exposedName)) {
          log.warn(`tool name collision on ${exposedName}; keeping the first. Enable server.namespaceTools to avoid this.`);
          continue;
        }
        this.tools.set(exposedName, {
          exposedName,
          upstream: name,
          name: t.name,
          title: t.title,
          description: t.description,
          inputSchema: t.inputSchema as Record<string, unknown>,
          outputSchema: t.outputSchema as Record<string, unknown> | undefined,
          annotations: t.annotations,
        });
      }
      cursor = page.nextCursor;
    } while (cursor);
  }

  list(): ToolInfo[] {
    return [...this.tools.values()];
  }

  resolve(exposedName: string): ToolInfo | undefined {
    return this.tools.get(exposedName);
  }

  config(name: string): UpstreamConfig | undefined {
    return this.clients.get(name)?.cfg ?? this.cfg.upstreams.find((u) => u.name === name);
  }

  async call(tool: ToolInfo, args: Record<string, unknown>, signal?: AbortSignal): Promise<ToolResult> {
    const entry = this.clients.get(tool.upstream);
    if (!entry) throw new Error(`upstream ${tool.upstream} is not connected`);
    const res = await entry.client.callTool({ name: tool.name, arguments: args }, undefined, { timeout: entry.cfg.timeoutMs ?? 60_000, signal });
    return res as ToolResult;
  }

  async close(): Promise<void> {
    await Promise.allSettled([...this.clients.values()].map((c) => c.client.close()));
  }
}
