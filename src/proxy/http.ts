import { randomUUID } from "node:crypto";
import { createServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import type { Principal } from "../controls/auth.js";
import { log, safeEqualHex, sha256 } from "../util/common.js";
import { DASHBOARD_HTML } from "./dashboard.js";
import type { Gateway } from "./gateway.js";
import { createMcpServer } from "./server.js";

const MAX_BODY = 4 * 1024 * 1024;
const isLoopback = (h: string) => ["127.0.0.1", "localhost", "::1"].includes(h);

async function readJson(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > MAX_BODY) throw Object.assign(new Error("body too large"), { status: 413 });
    chunks.push(c as Buffer);
  }
  const raw = Buffer.concat(chunks).toString("utf8");
  return raw ? JSON.parse(raw) : undefined;
}

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

/** Streamable HTTP endpoint for remote agents. Every request must carry a principal's bearer token. */
export function startMcpHttp(gateway: Gateway): Promise<HttpServer> {
  const { host, port, path } = gateway.cfg.http;
  if (!gateway.auth.requiresTokens && !isLoopback(host))
    throw new Error("Refusing to serve MCP over HTTP on a non-loopback host with no principal tokens configured.");
  const sessions = new Map<string, { transport: StreamableHTTPServerTransport; principal: Principal }>();

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://local");
      if (url.pathname === "/healthz") return send(res, 200, { ok: true });
      if (url.pathname !== path) return send(res, 404, { error: "not found" });

      let principal: Principal | null | undefined = gateway.auth.fromBearer(req.headers.authorization);
      if (!principal && !gateway.auth.requiresTokens) principal = gateway.auth.byId(gateway.cfg.stdioPrincipal);
      if (!principal) {
        res.setHeader("www-authenticate", 'Bearer realm="mcp-interlock"');
        return send(res, 401, { jsonrpc: "2.0", error: { code: -32001, message: "Unauthorized" }, id: null });
      }

      const body = req.method === "POST" ? await readJson(req) : undefined;
      const sid = req.headers["mcp-session-id"] as string | undefined;
      let entry = sid ? sessions.get(sid) : undefined;
      if (entry && entry.principal.id !== principal.id) return send(res, 403, { error: "session belongs to another principal" });

      if (!entry) {
        if (sid || req.method !== "POST" || !isInitializeRequest(body))
          return send(res, 400, { jsonrpc: "2.0", error: { code: -32000, message: "No valid session. Send initialize first." }, id: null });
        const p = principal;
        const transport: StreamableHTTPServerTransport = new StreamableHTTPServerTransport({
          sessionIdGenerator: () => randomUUID(),
          onsessioninitialized: (id) => { sessions.set(id, { transport, principal: p }); },
          ...(isLoopback(host) ? { enableDnsRebindingProtection: true, allowedHosts: [`${host}:${port}`, `localhost:${port}`, `127.0.0.1:${port}`] } : {}),
        });
        transport.onclose = () => { if (transport.sessionId) { sessions.delete(transport.sessionId); gateway.engine.deps.taint.forget(transport.sessionId); } };
        const mcp = createMcpServer(gateway, p, randomUUID());
        await mcp.connect(transport);
        entry = { transport, principal: p };
      }
      await entry.transport.handleRequest(req, res, body);
    } catch (e) {
      const err = e as Error & { status?: number };
      log.error(`http error: ${err.message}`);
      if (!res.headersSent) send(res, err.status ?? 500, { error: err.message });
    }
  });

  return new Promise((resolve) => server.listen(port, host, () => { log.info(`MCP over HTTP on http://${host}:${port}${path}`); resolve(server); }));
}

/** Admin API + approval dashboard. Separate port, loopback by default. */
export function startAdmin(gateway: Gateway): Promise<HttpServer> {
  const { host, port, token } = gateway.cfg.admin;
  if (!token && !isLoopback(host)) throw new Error("Refusing to start the admin API on a non-loopback host without admin.token.");
  if (!token) log.warn(`admin API has no token; it is only reachable on ${host}`);
  const tokenHash = token ? sha256(token) : null;

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://local");
      if (url.pathname === "/healthz") return send(res, 200, { ok: true });
      if (req.method === "GET" && (url.pathname === "/admin" || url.pathname === "/")) {
        res.writeHead(200, { "content-type": "text/html; charset=utf-8", "content-security-policy": "default-src 'self' 'unsafe-inline'" });
        return res.end(DASHBOARD_HTML);
      }
      if (!url.pathname.startsWith("/admin/api/")) return send(res, 404, { error: "not found" });
      if (tokenHash) {
        const m = /^Bearer\s+(.+)$/i.exec(req.headers.authorization ?? "");
        if (!m || !safeEqualHex(sha256(m[1]!.trim()), tokenHash)) return send(res, 401, { error: "unauthorized" });
      }
      const route = url.pathname.slice("/admin/api/".length);
      let body: Record<string, unknown> | undefined;
      try {
        body = (req.method === "POST" ? await readJson(req) : undefined) as Record<string, unknown> | undefined;
      } catch (e) {
        if (e instanceof SyntaxError) return send(res, 400, { error: "request body is not valid JSON" });
        throw e;
      }

      if (req.method === "GET" && route === "plugins") return send(res, 200, { plugins: gateway.plugins?.describe() ?? [] });
      const pm = /^plugins\/([a-z0-9-]+)\/(.*)$/.exec(route);
      if (pm) {
        if (!gateway.plugins) return send(res, 404, { error: "no plugins are loaded" });
        const r = await gateway.plugins.handleRoute(pm[1]!, req.method ?? "GET", pm[2]!, url.searchParams, body);
        return send(res, r.status, r.body);
      }

      if (req.method === "GET" && route === "approvals") {
        const status = url.searchParams.get("status") ?? undefined;
        return send(res, 200, { approvals: gateway.approvals.list(status as never) });
      }
      const m = /^approvals\/([\w-]+)\/(approve|deny)$/.exec(route);
      if (req.method === "POST" && m) {
        try {
          const a = gateway.approvals.resolve(m[1]!, m[2] === "approve" ? "approved" : "denied", String(body?.by ?? "admin"), body?.note ? String(body.note) : undefined);
          return send(res, 200, { approval: a });
        } catch (e) {
          return send(res, 409, { error: (e as Error).message });
        }
      }
      if (req.method === "GET" && route === "calls") {
        const limit = Math.min(500, Number(url.searchParams.get("limit") ?? 50));
        return send(res, 200, { calls: gateway.audit.memory.filter((r) => r.type === "tool_call").slice(-limit).reverse() });
      }
      if (req.method === "GET" && route === "calibration") return send(res, 200, { calibration: gateway.engine.deps.calibrator.stats() });
      if (req.method === "POST" && route === "feedback") {
        const verdict = body?.verdict === "harmful" ? "harmful" : body?.verdict === "benign" ? "benign" : null;
        if (!verdict || typeof body?.callId !== "string") return send(res, 400, { error: "need callId and verdict (harmful|benign)" });
        const r = gateway.feedback(body.callId, verdict, String(body.by ?? "admin"));
        return send(res, r.ok ? 200 : 404, r);
      }
      return send(res, 404, { error: "not found" });
    } catch (e) {
      const err = e as Error & { status?: number };
      if (!res.headersSent) send(res, err.status ?? 500, { error: err.message });
    }
  });
  return new Promise((resolve) => {
    server.once("error", (e: NodeJS.ErrnoException) => {
      // Several stdio proxies can run at once (one per agent). Only the first gets the admin port.
      if (e.code === "EADDRINUSE") log.warn(`admin port ${port} is in use; this instance runs without its own dashboard`);
      else log.error(`admin server error: ${e.message}`);
      resolve(server);
    });
    server.listen(port, host, () => { log.info(`admin dashboard on http://${host}:${port}/admin`); resolve(server); });
  });
}
