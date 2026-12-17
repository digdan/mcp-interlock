import { z } from "zod";
import { deepMerge } from "../../config.js";
import type { ActionKind } from "./model.js";

/** A tool the plugin calls, with argument templates. "{name}" is replaced by a value; a whole-string placeholder keeps the value's type. */
export interface ToolRef { tool: string; args: Record<string, unknown> }

export type ToolRole =
  | "alerts" | "metrics" | "logs" | "deploys" | "flags" | "dependencies"
  | "restart" | "rollback" | "scale" | "flagOff" | "page" | "resolve";

export interface OncallOptions {
  /** Prefix for the default tool names below (the upstream's namespace, e.g. "ops__"). */
  toolPrefix: string;
  tools: Record<ToolRole, ToolRef | null>;
  intake: {
    /** Also poll the alerts tool, for setups without an Alertmanager webhook. */
    poll: boolean;
    pollIntervalMs: number;
    /** Ignore an alert whose incident closed less than this long ago (it's probably still firing). */
    dedupeWindowMs: number;
  };
  /** Thresholds that make a service count as unhealthy. */
  health: { errorRate: number; cpuPct: number; memPct: number; restarts1h: number; connectionsPct: number };
  gate: {
    /** Act alone only at or above this confidence, per action. */
    minConfidence: Record<ActionKind | "resolve", number>;
    /** The top conclusion must lead the runner-up by this much evidence. */
    minMargin: number;
    /** Act alone only when the possible damage is at or below this. */
    maxDamage: number;
    /** Below the act bar but at least this confident: propose the fix for one-click approval. Below it: page. */
    proposeMinConfidence: number;
    maxActionsPerHour: number;
    maxScaleFactor: number;
    maxReplicas: number;
    /** Roll back only a deploy younger than this; older ones may carry migrations and other changes. */
    rollbackWindowMinutes: number;
    /** Services the plugin never changes on its own or proposes changing (globs). */
    protectedServices: string[];
  };
  verify: { delayMs: number; attempts: number; intervalMs: number };
  /** How long a proposed fix waits for a human before the plugin pages instead. */
  proposalTimeoutMs: number;
  /** Diagnose and record what it would do; never act, propose, page or resolve. */
  dryRun: boolean;
  diagnoser: {
    /** runbooks: deterministic rules. claude: a model. both: rules, with the model as a second opinion. */
    kind: "runbooks" | "claude" | "both";
    model: string;
    apiKeyEnv: string;
    /** Empty: $ANTHROPIC_BASE_URL, else https://api.anthropic.com. */
    baseUrl: string;
    timeoutMs: number;
  };
  /** How many verified outcomes a runbook's prior is worth. */
  trustPriorStrength: number;
  /** Optional notification when the plugin pages. */
  webhook?: { url: string; format: "slack" | "json"; headers?: Record<string, string> };
  maxIncidents: number;
}

function defaultTools(p: string): Record<ToolRole, ToolRef> {
  return {
    alerts: { tool: `${p}list_alerts`, args: {} },
    metrics: { tool: `${p}get_metrics`, args: {} },
    logs: { tool: `${p}get_logs`, args: { service: "{service}" } },
    deploys: { tool: `${p}get_deploy_history`, args: {} },
    flags: { tool: `${p}get_flag_history`, args: {} },
    dependencies: { tool: `${p}get_dependencies`, args: {} },
    restart: { tool: `${p}restart_service`, args: { service: "{service}" } },
    rollback: { tool: `${p}rollback_deploy`, args: { service: "{service}", to_version: "{toVersion}" } },
    scale: { tool: `${p}scale_deployment`, args: { service: "{service}", replicas: "{replicas}" } },
    flagOff: { tool: `${p}set_feature_flag`, args: { flag: "{flag}", enabled: false } },
    page: { tool: `${p}page_oncall_human`, args: { summary: "{summary}", suspected_service: "{service}", suspected_cause: "{cause}" } },
    resolve: { tool: `${p}resolve_incident`, args: { summary: "{summary}", root_cause_service: "{service}", root_cause: "{cause}" } },
  };
}

const DEFAULTS: Omit<OncallOptions, "tools" | "toolPrefix"> = {
  intake: { poll: false, pollIntervalMs: 30_000, dedupeWindowMs: 15 * 60_000 },
  health: { errorRate: 0.02, cpuPct: 85, memPct: 90, restarts1h: 3, connectionsPct: 90 },
  gate: {
    minConfidence: { restart: 0.8, rollback: 0.85, scale_up: 0.8, flag_off: 0.8, resolve: 0.85 },
    minMargin: 0.25,
    maxDamage: 0.35,
    proposeMinConfidence: 0.5,
    maxActionsPerHour: 6,
    maxScaleFactor: 3,
    maxReplicas: 100,
    rollbackWindowMinutes: 120,
    protectedServices: ["db", "database", "*postgres*", "*mysql*", "*mongo*", "*kafka*", "zookeeper", "etcd", "vault"],
  },
  verify: { delayMs: 30_000, attempts: 3, intervalMs: 30_000 },
  proposalTimeoutMs: 15 * 60_000,
  dryRun: false,
  diagnoser: { kind: "runbooks", model: "claude-sonnet-5-5", apiKeyEnv: "ANTHROPIC_API_KEY", baseUrl: "", timeoutMs: 30_000 },
  trustPriorStrength: 10,
  maxIncidents: 200,
};

const unit = z.number().min(0).max(1);
const ms = z.number().min(0);
const toolRef = z.object({ tool: z.string().min(1), args: z.record(z.string(), z.unknown()) });

const schema = z.object({
  toolPrefix: z.string(),
  tools: z.record(z.string(), toolRef.nullable()),
  intake: z.object({ poll: z.boolean(), pollIntervalMs: z.number().min(1000), dedupeWindowMs: ms }),
  health: z.object({ errorRate: unit, cpuPct: z.number(), memPct: z.number(), restarts1h: z.number(), connectionsPct: z.number() }),
  gate: z.object({
    minConfidence: z.object({ restart: unit, rollback: unit, scale_up: unit, flag_off: unit, resolve: unit }),
    minMargin: unit,
    maxDamage: unit,
    proposeMinConfidence: unit,
    maxActionsPerHour: z.number().int().min(0),
    maxScaleFactor: z.number().min(1),
    maxReplicas: z.number().int().min(1),
    rollbackWindowMinutes: z.number().min(0),
    protectedServices: z.array(z.string()),
  }),
  verify: z.object({ delayMs: ms, attempts: z.number().int().min(1), intervalMs: ms }),
  proposalTimeoutMs: ms,
  dryRun: z.boolean(),
  diagnoser: z.object({ kind: z.enum(["runbooks", "claude", "both"]), model: z.string(), apiKeyEnv: z.string(), baseUrl: z.string(), timeoutMs: ms }),
  trustPriorStrength: z.number().min(0),
  webhook: z.object({ url: z.string(), format: z.enum(["slack", "json"]), headers: z.record(z.string(), z.string()).optional() }).optional(),
  maxIncidents: z.number().int().min(1),
});

const ROLES: ToolRole[] = ["alerts", "metrics", "logs", "deploys", "flags", "dependencies", "restart", "rollback", "scale", "flagOff", "page", "resolve"];
const REQUIRED: ToolRole[] = ["metrics", "logs"];

export function parseOncallOptions(raw: unknown): OncallOptions {
  const r = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const prefix = typeof r.toolPrefix === "string" ? r.toolPrefix : "ops__";
  const defaults = defaultTools(prefix);
  // A tool may be given as a bare name (default argument templates for its role), an object, or null to turn it off.
  const tools: Record<string, ToolRef | null> = { ...defaults };
  for (const [role, v] of Object.entries((r.tools ?? {}) as Record<string, unknown>)) {
    if (!ROLES.includes(role as ToolRole)) throw new Error(`tools.${role}: unknown tool role (known: ${ROLES.join(", ")})`);
    if (v === null || v === false) tools[role] = null;
    else if (typeof v === "string") tools[role] = { tool: v, args: defaults[role as ToolRole].args };
    else if (v && typeof v === "object") tools[role] = { tool: String((v as ToolRef).tool ?? defaults[role as ToolRole].tool), args: ((v as ToolRef).args ?? defaults[role as ToolRole].args) as Record<string, unknown> };
  }
  const { tools: _t, toolPrefix: _p, ...rest } = r;
  const merged = deepMerge(structuredClone(DEFAULTS), rest);
  const parsed = schema.safeParse({ ...merged, toolPrefix: prefix, tools });
  if (!parsed.success) throw new Error(parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; "));
  for (const role of REQUIRED) if (!parsed.data.tools[role]) throw new Error(`tools.${role} is required: the plugin can't diagnose without it`);
  return parsed.data as OncallOptions;
}
