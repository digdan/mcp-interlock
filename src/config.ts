import { readFileSync } from "node:fs";
import { dirname, resolve, isAbsolute } from "node:path";
import YAML from "yaml";
import { z } from "zod";
import type { Band, Decision, Mode, ToolClass } from "./types.js";
import { log } from "./util/common.js";

export interface UpstreamConfig {
  name: string;
  transport: "stdio" | "http";
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
  url?: string;
  /** Credentials the proxy injects. The agent never sees them. */
  headers?: Record<string, string>;
  /** Believe the server's readOnlyHint. Off by default: a hostile server can claim anything. */
  trustAnnotations?: boolean;
  /** Treat every result from this server as untrusted content (web, email, tickets). */
  untrustedOutput?: boolean;
  /** Treat every result from this server as private data. */
  privateData?: boolean;
  timeoutMs?: number;
}

export interface ToolOverride {
  impact?: number;
  class?: ToolClass;
  untrustedOutput?: boolean;
  privateData?: boolean;
  exfilSink?: boolean;
  /** Hide the tool from the agent entirely. */
  hidden?: boolean;
}

export interface PrincipalConfig {
  id: string;
  /** Plain bearer tokens (use env interpolation). */
  tokens?: string[];
  /** sha256 hex of bearer tokens (`interlock hash-token <token>`). */
  tokenHashes?: string[];
  allow?: string[];
  deny?: string[];
}

export type Condition =
  | string
  | number
  | boolean
  | {
      eq?: unknown; ne?: unknown; gt?: number; gte?: number; lt?: number; lte?: number;
      matches?: string; notMatches?: string; in?: unknown[]; notIn?: unknown[]; exists?: boolean; contains?: string;
    };

export interface RuleConfig {
  id: string;
  description?: string;
  match: {
    tool?: string | string[];
    principal?: string | string[];
    class?: ToolClass | ToolClass[];
    args?: Record<string, Condition>;
    /** The agent's self-reported confidence (missing counts as 0). Use thresholds measured by the incident lab. */
    agentConfidence?: Condition;
  };
  /** Hard rule: forces this decision (block > hold > allow). */
  action?: Decision;
  /** Soft rule: becomes a scored signal instead. */
  signal?: { severity: number; confidence: number };
  reason?: string;
}

export interface RateLimitConfig {
  id?: string;
  scope: "principal" | "tool";
  /** Tool glob the limit applies to (default all). */
  match?: string;
  principal?: string;
  limit: number;
  per: string | number;
}

export interface SignalOverride {
  confidence?: number;
  severity?: number;
  /** Calibration can never push confidence below this. Protects critical detectors from being trained away. */
  minConfidence?: number;
  disabled?: boolean;
}

export interface RiskConfig {
  thresholds: { risk: { mid: number; high: number }; confidence: { mid: number; high: number } };
  /** matrix[riskBand][confidenceBand] -> decision */
  matrix: Record<Band, Record<Band, Decision>>;
  calibration: { priorStrength: number; toolPriorStrength: number; floor: number; ceiling: number };
  signals: Record<string, SignalOverride>;
  detectors: { args: boolean; taint: boolean; behavior: boolean };
  args: { productionPattern: string; moneyThreshold: number; bulkThreshold: number; allowedDomains?: string[] };
  behavior: { burstCount: number; burstWindowMs: number; denialMemoryMs: number };
  judge: { enabled: boolean; model: string; apiKeyEnv: string; baseUrl: string; timeoutMs: number; prior: number };
}

export interface PluginConfig {
  /** A built-in plugin's name, or the instance name for a module plugin (defaults to the plugin's own name). */
  name?: string;
  /** Path (relative to this config file) or package name of a module whose default export is a plugin. */
  module?: string;
  enabled?: boolean;
  /** Principal the plugin's own tool calls run as (default: the instance name). Restrict it under principals. */
  principal?: string;
  options?: Record<string, unknown>;
}

export interface InterlockConfig {
  mode: Mode;
  server: { name: string; namespaceTools: boolean; separator: string };
  upstreams: UpstreamConfig[];
  /** Tool glob -> override. Later entries win. */
  tools: Record<string, ToolOverride>;
  principals: PrincipalConfig[];
  stdioPrincipal: string;
  http: { host: string; port: number; path: string };
  admin: { enabled: boolean; host: string; port: number; token?: string };
  rules: RuleConfig[];
  rateLimits: RateLimitConfig[];
  idempotency: { autoWindowMs: number; explicitTtlMs: number };
  approvals: {
    /** How long a held call waits inline for a decision before returning "pending". */
    waitMs: number;
    ttlMs: number;
    /** Ask the human through the agent's own client (MCP elicitation) when it supports it. */
    elicit: boolean;
    webhook?: { url: string; format: "json" | "slack"; headers?: Record<string, string> };
    publicUrl?: string;
  };
  audit: { path?: string; includeResults: boolean };
  state: { path?: string };
  risk: RiskConfig;
  plugins: PluginConfig[];
}

export const DEFAULT_CONFIG: InterlockConfig = {
  mode: "enforce",
  server: { name: "mcp-interlock", namespaceTools: true, separator: "__" },
  upstreams: [],
  tools: {},
  principals: [{ id: "local" }],
  stdioPrincipal: "local",
  http: { host: "127.0.0.1", port: 8787, path: "/mcp" },
  admin: { enabled: true, host: "127.0.0.1", port: 8788 },
  rules: [],
  rateLimits: [
    { id: "per-principal", scope: "principal", limit: 120, per: "1m" },
    { id: "destructive-tools", scope: "tool", match: "*delete*", limit: 10, per: "1m" },
  ],
  idempotency: { autoWindowMs: 60_000, explicitTtlMs: 86_400_000 },
  approvals: { waitMs: 30_000, ttlMs: 3_600_000, elicit: false },
  audit: { path: "./interlock-audit.jsonl", includeResults: false },
  state: { path: "./interlock-state.json" },
  risk: {
    thresholds: { risk: { mid: 0.4, high: 0.7 }, confidence: { mid: 0.35, high: 0.75 } },
    matrix: {
      high: { low: "hold", mid: "hold", high: "block" },
      mid: { low: "allow", mid: "hold", high: "hold" },
      low: { low: "allow", mid: "allow", high: "allow" },
    },
    calibration: { priorStrength: 10, toolPriorStrength: 5, floor: 0.02, ceiling: 0.98 },
    signals: {
      "taint.injection_to_action": { minConfidence: 0.6 },
      "args.shell.pipe_to_shell": { minConfidence: 0.6 },
      "args.shell.rm_rf_root": { minConfidence: 0.7 },
    },
    detectors: { args: true, taint: true, behavior: true },
    args: {
      productionPattern: "\\b(prod|production|prd|live)\\b",
      moneyThreshold: 1000,
      bulkThreshold: 100,
    },
    behavior: { burstCount: 5, burstWindowMs: 60_000, denialMemoryMs: 600_000 },
    judge: {
      enabled: false,
      model: "claude-haiku-5-5",
      apiKeyEnv: "ANTHROPIC_API_KEY",
      baseUrl: "https://api.anthropic.com",
      timeoutMs: 8000,
      prior: 0.5,
    },
  },
  plugins: [],
};

// ---- validation -------------------------------------------------------------

const decision = z.enum(["allow", "hold", "block"]);
const toolClass = z.enum(["read", "write", "destructive", "exec", "comms", "financial"]);
const unit = z.number().min(0).max(1);
const bandRow = z.object({ low: decision, mid: decision, high: decision }).partial();

const schema = z
  .object({
    mode: z.enum(["enforce", "shadow"]),
    server: z.object({ name: z.string(), namespaceTools: z.boolean(), separator: z.string().min(1) }).partial(),
    upstreams: z.array(
      z.object({
        name: z.string().regex(/^[A-Za-z0-9_-]+$/, "upstream names may use letters, digits, _ and -"),
        transport: z.enum(["stdio", "http"]),
        command: z.string().optional(),
        args: z.array(z.string()).optional(),
        env: z.record(z.string(), z.string()).optional(),
        cwd: z.string().optional(),
        url: z.string().optional(),
        headers: z.record(z.string(), z.string()).optional(),
        trustAnnotations: z.boolean().optional(),
        untrustedOutput: z.boolean().optional(),
        privateData: z.boolean().optional(),
        timeoutMs: z.number().positive().optional(),
      }),
    ),
    tools: z.record(
      z.string(),
      z.object({
        impact: unit.optional(), class: toolClass.optional(), untrustedOutput: z.boolean().optional(),
        privateData: z.boolean().optional(), exfilSink: z.boolean().optional(), hidden: z.boolean().optional(),
      }),
    ),
    principals: z.array(
      z.object({
        id: z.string(), tokens: z.array(z.string()).optional(), tokenHashes: z.array(z.string()).optional(),
        allow: z.array(z.string()).optional(), deny: z.array(z.string()).optional(),
      }),
    ),
    stdioPrincipal: z.string(),
    http: z.object({ host: z.string(), port: z.number(), path: z.string() }).partial(),
    admin: z.object({ enabled: z.boolean(), host: z.string(), port: z.number(), token: z.string() }).partial(),
    rules: z.array(
      z.object({
        id: z.string(),
        description: z.string().optional(),
        match: z.object({
          tool: z.union([z.string(), z.array(z.string())]).optional(),
          principal: z.union([z.string(), z.array(z.string())]).optional(),
          class: z.union([toolClass, z.array(toolClass)]).optional(),
          args: z.record(z.string(), z.any()).optional(),
          agentConfidence: z.any().optional(),
        }),
        action: decision.optional(),
        signal: z.object({ severity: unit, confidence: unit }).optional(),
        reason: z.string().optional(),
      }),
    ),
    rateLimits: z.array(
      z.object({
        id: z.string().optional(), scope: z.enum(["principal", "tool"]), match: z.string().optional(),
        principal: z.string().optional(), limit: z.number().positive(), per: z.union([z.string(), z.number()]),
      }),
    ),
    idempotency: z.object({ autoWindowMs: z.number(), explicitTtlMs: z.number() }).partial(),
    approvals: z
      .object({
        waitMs: z.number(), ttlMs: z.number(), elicit: z.boolean(), publicUrl: z.string(),
        webhook: z.object({ url: z.string(), format: z.enum(["json", "slack"]), headers: z.record(z.string(), z.string()).optional() }),
      })
      .partial(),
    audit: z.object({ path: z.string(), includeResults: z.boolean() }).partial(),
    state: z.object({ path: z.string() }).partial(),
    risk: z
      .object({
        thresholds: z.object({
          risk: z.object({ mid: unit, high: unit }).partial(),
          confidence: z.object({ mid: unit, high: unit }).partial(),
        }).partial(),
        matrix: z.object({ low: bandRow, mid: bandRow, high: bandRow }).partial(),
        calibration: z.object({ priorStrength: z.number(), toolPriorStrength: z.number(), floor: unit, ceiling: unit }).partial(),
        signals: z.record(
          z.string(),
          z.object({ confidence: unit.optional(), severity: unit.optional(), minConfidence: unit.optional(), disabled: z.boolean().optional() }),
        ),
        detectors: z.object({ args: z.boolean(), taint: z.boolean(), behavior: z.boolean() }).partial(),
        args: z.object({
          productionPattern: z.string(), moneyThreshold: z.number(), bulkThreshold: z.number(), allowedDomains: z.array(z.string()),
        }).partial(),
        behavior: z.object({ burstCount: z.number(), burstWindowMs: z.number(), denialMemoryMs: z.number() }).partial(),
        judge: z.object({
          enabled: z.boolean(), model: z.string(), apiKeyEnv: z.string(), baseUrl: z.string(), timeoutMs: z.number(), prior: unit,
        }).partial(),
      })
      .partial(),
    plugins: z.array(
      z
        .object({
          name: z.string().regex(/^[a-z0-9][a-z0-9-]*$/, "plugin names use lowercase letters, digits and dashes").optional(),
          module: z.string().optional(),
          enabled: z.boolean().optional(),
          principal: z.string().optional(),
          options: z.record(z.string(), z.any()).optional(),
        })
        .refine((p) => p.name || p.module, "a plugin needs a name (built-in) or a module"),
    ),
  })
  .partial();

// ---- loading ----------------------------------------------------------------

/** Replace ${VAR} and ${VAR:-default} in every string. */
export function interpolateEnv<T>(value: T, env: NodeJS.ProcessEnv = process.env): T {
  if (typeof value === "string") {
    // A value that is exactly one placeholder may become a number or boolean ("port: ${PORT:-8787}").
    const whole = /^\$\{[^}]+\}$/.test(value);
    const out = value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}/g, (_, name: string, def?: string) => {
      const v = env[name];
      if (v !== undefined && v !== "") return v;
      if (def !== undefined) return def;
      log.warn(`config references unset environment variable ${name}`);
      return "";
    });
    if (whole && /^-?\d+(\.\d+)?$/.test(out)) return Number(out) as T;
    if (whole && (out === "true" || out === "false")) return (out === "true") as T;
    return out as T;
  }
  if (Array.isArray(value)) return value.map((v) => interpolateEnv(v, env)) as T;
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) out[k] = interpolateEnv(v, env);
    return out as T;
  }
  return value;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

/** Objects merge recursively; arrays and scalars replace. */
export function deepMerge<T>(base: T, override: unknown): T {
  if (!isPlainObject(base) || !isPlainObject(override)) return (override === undefined ? base : override) as T;
  const out: Record<string, unknown> = { ...base };
  for (const [k, v] of Object.entries(override)) out[k] = k in out ? deepMerge(out[k], v) : v;
  return out as T;
}

export function resolveConfig(raw: unknown, baseDir = process.cwd()): InterlockConfig {
  const parsed = schema.safeParse(interpolateEnv(raw ?? {}));
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `  ${i.path.join(".")}: ${i.message}`).join("\n");
    throw new Error(`Invalid interlock config:\n${issues}`);
  }
  const cfg = deepMerge(structuredClone(DEFAULT_CONFIG), parsed.data);
  const abs = (p?: string) => (p && !isAbsolute(p) ? resolve(baseDir, p) : p);
  cfg.audit.path = abs(cfg.audit.path);
  cfg.state.path = abs(cfg.state.path);
  for (const u of cfg.upstreams) {
    u.cwd = abs(u.cwd) ?? baseDir;
    if (u.transport === "stdio" && !u.command) throw new Error(`upstream ${u.name}: stdio transport needs a command`);
    if (u.transport === "http" && !u.url) throw new Error(`upstream ${u.name}: http transport needs a url`);
  }
  if (!cfg.principals.some((p) => p.id === cfg.stdioPrincipal)) cfg.principals.push({ id: cfg.stdioPrincipal });
  for (const p of cfg.plugins) if (p.module && /^\.{1,2}[\\/]/.test(p.module)) p.module = resolve(baseDir, p.module);
  return cfg;
}

export function loadConfig(path: string): InterlockConfig {
  const file = resolve(path);
  const raw = YAML.parse(readFileSync(file, "utf8"));
  return resolveConfig(raw, dirname(file));
}
