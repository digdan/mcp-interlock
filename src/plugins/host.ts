import { isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";
import type { InterlockConfig, PluginConfig } from "../config.js";
import type { Approval } from "../controls/approvals.js";
import type { Gateway } from "../proxy/gateway.js";
import { isHidden } from "../risk/profile.js";
import { META_AGENT_CONFIDENCE, META_AGENT_RATIONALE, META_DECISION, META_IDEMPOTENCY_KEY, META_REQUIRE_APPROVAL, type ToolInfo } from "../types.js";
import { log } from "../util/common.js";
import { BUILTIN_PLUGINS } from "./builtin.js";
import type {
  CallEvent, InterlockPlugin, PanelData, PluginCallOptions, PluginCallResult, PluginContext, PluginEvents, PluginInstance, PluginLogger, RouteHandler,
} from "./types.js";

const NAME_RE = /^[a-z0-9][a-z0-9-]*$/;

interface Loaded {
  name: string;
  plugin: InterlockPlugin<unknown>;
  options: unknown;
  principal: string;
  source: string;
  instance?: PluginInstance;
  status: "loaded" | "ready" | "running" | "standby" | "failed" | "stopped";
  error?: string;
  routes: Array<{ method: string; parts: string[]; handler: RouteHandler; pattern: string }>;
  panel?: () => PanelData;
  listeners: { [E in keyof PluginEvents]: Array<PluginEvents[E]> };
  detectors: number;
  profilers: number;
}

/** Turn a module's exports into a plugin, or explain what's wrong. */
function asPlugin(mod: Record<string, unknown>, source: string): InterlockPlugin<unknown> {
  const p = (mod.default ?? mod.plugin) as InterlockPlugin<unknown> | undefined;
  if (!p || typeof p !== "object" || typeof p.name !== "string" || typeof p.setup !== "function")
    throw new Error(`${source} does not export a plugin (expected a default export with a name and a setup function)`);
  return p;
}

async function importPlugin(spec: string): Promise<InterlockPlugin<unknown>> {
  const url = isAbsolute(spec) ? pathToFileURL(spec).href : spec;
  return asPlugin((await import(url)) as Record<string, unknown>, spec);
}

function prefixedLogger(name: string): PluginLogger {
  const p = `[${name}] `;
  return {
    debug: (m, e) => log.debug(p + m, e),
    info: (m, e) => log.info(p + m, e),
    warn: (m, e) => log.warn(p + m, e),
    error: (m, e) => log.error(p + m, e),
  };
}

function textOf(result: { content?: Array<{ text?: string }> }): string {
  return (result.content ?? []).map((c) => c.text ?? "").join("\n");
}

/**
 * Loads plugins from config, gives each a context, and routes admin requests, dashboard panels
 * and gateway events to them.
 *
 * Lifecycle: `load(cfg)` (before the gateway exists, so plugin principals can be registered)
 * → `attach(gateway)` (runs each plugin's setup) → `start({ leader })` → `stop()`.
 */
export class PluginHost {
  private readonly loaded: Loaded[] = [];
  private gateway?: Gateway;

  private constructor() {}

  get names(): string[] {
    return this.loaded.map((l) => l.name);
  }

  static async load(cfg: InterlockConfig, extra: Record<string, () => Promise<InterlockPlugin<unknown>>> = {}): Promise<PluginHost> {
    const host = new PluginHost();
    const builtins = { ...BUILTIN_PLUGINS, ...extra };
    for (const pc of cfg.plugins) {
      if (pc.enabled === false) continue;
      const { plugin, source } = await resolvePlugin(pc, builtins);
      const name = pc.name ?? plugin.name;
      if (!NAME_RE.test(name)) throw new Error(`plugin name "${name}" must use lowercase letters, digits and dashes`);
      if (host.loaded.some((l) => l.name === name)) throw new Error(`two plugins are named "${name}"; give one a different name`);
      let options: unknown;
      try {
        options = plugin.parseOptions ? plugin.parseOptions(pc.options ?? {}) : (pc.options ?? {});
      } catch (e) {
        throw new Error(`plugin ${name}: invalid options: ${(e as Error).message}`);
      }
      const principal = pc.principal ?? name;
      if (!cfg.principals.some((p) => p.id === principal)) cfg.principals.push({ id: principal });
      host.loaded.push({
        name, plugin, options, principal, source, status: "loaded", routes: [],
        listeners: { call: [], "approval:created": [], "approval:resolved": [] }, detectors: 0, profilers: 0,
      });
    }
    return host;
  }

  /** Run every plugin's setup against this gateway. A setup that throws stops startup. */
  async attach(gateway: Gateway): Promise<void> {
    this.gateway = gateway;
    gateway.plugins = this;
    for (const l of this.loaded) {
      try {
        const inst = await l.plugin.setup(this.context(l));
        if (inst) l.instance = inst;
        l.status = "ready";
      } catch (e) {
        throw new Error(`plugin ${l.name}: setup failed: ${(e as Error).message}`);
      }
      log.info(`plugin ${l.name}${l.plugin.version ? ` ${l.plugin.version}` : ""} loaded (${l.source}; principal "${l.principal}")`);
    }
    gateway.engine.invalidateProfiles();
    gateway.on("call", (e: CallEvent) => this.emit("call", e));
    gateway.approvals.on("created", (a: Approval) => this.emit("approval:created", a));
    gateway.approvals.on("resolved", (a: Approval) => this.emit("approval:resolved", a));
  }

  /**
   * Start background services. `leader` is false when another interlock process owns the admin
   * port; singleton plugins then stay on standby so only one copy acts.
   */
  async start(opts: { leader: boolean }): Promise<void> {
    for (const l of this.loaded) {
      if (!l.instance?.start) { l.status = "running"; continue; }
      if (l.plugin.singleton !== false && !opts.leader) {
        l.status = "standby";
        log.info(`plugin ${l.name}: another interlock process owns the admin port, so its service runs there, not here`);
        continue;
      }
      try {
        await l.instance.start();
        l.status = "running";
      } catch (e) {
        l.status = "failed";
        l.error = (e as Error).message;
        log.error(`plugin ${l.name} failed to start: ${l.error}`);
      }
    }
  }

  async stop(): Promise<void> {
    for (const l of [...this.loaded].reverse()) {
      if (l.status !== "running" || !l.instance?.stop) continue;
      try {
        await l.instance.stop();
      } catch (e) {
        log.warn(`plugin ${l.name} failed to stop cleanly: ${(e as Error).message}`);
      }
      l.status = "stopped";
    }
  }

  describe(): Array<Record<string, unknown>> {
    return this.loaded.map((l) => {
      let panel: PanelData | null = null;
      if (l.panel) {
        try { panel = l.panel(); } catch (e) { panel = { title: l.name, summary: `panel failed: ${(e as Error).message}`, items: [] }; }
      }
      let status: string | undefined;
      try { status = l.instance?.status?.(); } catch { status = undefined; }
      return {
        name: l.name, version: l.plugin.version, description: l.plugin.description, source: l.source, principal: l.principal,
        status: l.status, ...(status ? { detail: status } : {}), ...(l.error ? { error: l.error } : {}),
        detectors: l.detectors, profilers: l.profilers, routes: l.routes.map((r) => `${r.method} ${r.pattern}`), panel,
      };
    });
  }

  async handleRoute(name: string, method: string, path: string, query: URLSearchParams, body: unknown): Promise<{ status: number; body: unknown }> {
    const l = this.loaded.find((x) => x.name === name);
    if (!l) return { status: 404, body: { error: `no plugin named ${name}` } };
    const parts = path.split("/").filter(Boolean);
    for (const r of l.routes) {
      if (r.method !== method.toUpperCase() || r.parts.length !== parts.length) continue;
      const params: Record<string, string> = {};
      if (!r.parts.every((p, i) => (p.startsWith(":") ? ((params[p.slice(1)] = decodeURIComponent(parts[i]!)), true) : p === parts[i]))) continue;
      try {
        const out = await r.handler({ method, path, params, query, body });
        if (out && typeof out === "object" && "body" in out && Object.keys(out).every((k) => k === "body" || k === "status"))
          return { status: (out as { status?: number }).status ?? 200, body: (out as { body: unknown }).body };
        return { status: 200, body: out ?? { ok: true } };
      } catch (e) {
        log.warn(`plugin ${name} route ${method} ${path} failed: ${(e as Error).message}`);
        return { status: 500, body: { error: (e as Error).message } };
      }
    }
    return { status: 404, body: { error: `plugin ${name} has no route ${method} ${path}` } };
  }

  private emit<E extends keyof PluginEvents>(event: E, payload: Parameters<PluginEvents[E]>[0]): void {
    for (const l of this.loaded) {
      for (const h of l.listeners[event]) {
        try {
          (h as (p: typeof payload) => void)(payload);
        } catch (e) {
          log.warn(`plugin ${l.name} ${event} handler failed: ${(e as Error).message}`);
        }
      }
    }
  }

  private context(l: Loaded): PluginContext<unknown> {
    const gw = this.gateway!;
    return {
      name: l.name,
      options: l.options,
      log: prefixedLogger(l.name),
      config: gw.cfg,
      principal: l.principal,

      addDetector: (detector) => {
        if (!detector?.id || typeof detector.check !== "function") throw new Error("a detector needs an id and a check function");
        gw.engine.deps.plugins.detectors.push({ plugin: l.name, detector });
        l.detectors++;
      },
      addProfiler: (fn) => {
        gw.engine.deps.plugins.profilers.push({ plugin: l.name, fn });
        gw.engine.invalidateProfiles();
        l.profilers++;
      },
      addRoute: (method, pattern, handler) => {
        const clean = pattern.replace(/^\/+|\/+$/g, "");
        l.routes.push({ method: method.toUpperCase(), parts: clean.split("/").filter(Boolean), handler, pattern: clean });
      },
      setPanel: (render) => { l.panel = render; },
      on: (event, handler) => { (l.listeners[event] as Array<typeof handler>).push(handler); },

      listTools: (): ToolInfo[] => {
        const p = gw.auth.byId(l.principal);
        if (!p) return [];
        return gw.upstreams.list().filter((t) => !isHidden(t, gw.cfg) && gw.auth.authorize(p, t.exposedName).ok);
      },

      callTool: async (name: string, args: Record<string, unknown>, opts: PluginCallOptions = {}): Promise<PluginCallResult> => {
        const principal = gw.auth.byId(l.principal);
        if (!principal) throw new Error(`principal ${l.principal} is not configured`);
        const meta: Record<string, unknown> = {};
        if (opts.idempotencyKey) meta[META_IDEMPOTENCY_KEY] = `${l.name}:${opts.idempotencyKey}`;
        if (typeof opts.confidence === "number") meta[META_AGENT_CONFIDENCE] = opts.confidence;
        if (opts.rationale) meta[META_AGENT_RATIONALE] = opts.rationale;
        if (opts.requireApproval) meta[META_REQUIRE_APPROVAL] = true;
        const result = await gw.callTool({ principal, sessionId: opts.sessionId ?? `plugin:${l.name}`, name, args, meta });
        const d = (result._meta?.[META_DECISION] ?? {}) as { callId?: string; decision?: "allow" | "hold" | "block"; approvalId?: string; executed?: boolean; risk?: number; confidence?: number };
        const executed = d.executed === true;
        return {
          result,
          text: textOf(result),
          isError: !!result.isError,
          callId: d.callId,
          decision: d.decision,
          approvalId: d.approvalId,
          pending: d.decision === "hold" && !executed,
          refused: d.decision === "block" || (!d.decision && /^Unknown tool/.test(textOf(result))),
          risk: d.risk,
          confidence: d.confidence,
        };
      },

      waitForApproval: async (approvalId: string, ms: number) => {
        const a = await gw.approvals.wait(approvalId, ms);
        return a ?? gw.approvals.get(approvalId);
      },

      audit: (type, data) => { gw.audit.append(`plugin.${l.name}.${type}`, data); },

      state: {
        get: <T>() => gw.pluginState.get(l.name) as T | undefined,
        set: (value: unknown) => { gw.pluginState.set(l.name, value); gw.persistSoon(); },
      },
    };
  }
}

async function resolvePlugin(
  pc: PluginConfig,
  builtins: Record<string, () => Promise<InterlockPlugin<unknown>>>,
): Promise<{ plugin: InterlockPlugin<unknown>; source: string }> {
  if (pc.module) {
    try {
      return { plugin: await importPlugin(pc.module), source: pc.module };
    } catch (e) {
      throw new Error(`could not load plugin module ${pc.module}: ${(e as Error).message}`);
    }
  }
  const make = builtins[pc.name!];
  if (!make) throw new Error(`unknown plugin "${pc.name}". Built-in plugins: ${Object.keys(builtins).join(", ") || "none"}. For your own, set module: ./path/to/plugin.js`);
  return { plugin: await make(), source: "built-in" };
}
