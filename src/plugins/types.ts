/**
 * The plugin API.
 *
 * A plugin is in-process code the operator installs. It can:
 *   - add detectors (evidence about calls) and tool profilers (facts about tools),
 *   - serve routes under the admin API and show a panel on the dashboard,
 *   - listen to calls and approvals,
 *   - run a background service that makes tool calls of its own.
 *
 * One rule holds across all of it: a plugin can make interlock stricter, never looser.
 * Its detectors can add signals, raise impact, and force a hold or a block, but can't allow
 * a call or lower its impact. Its own tool calls go through the same gateway as any agent's,
 * as its own principal, so they are scored, held, blocked and audited like everyone else's.
 * That rule protects against plugin bugs. It is not a sandbox: plugins run with the proxy's
 * privileges, so install only plugins you would run as your own code.
 */
import type { InterlockConfig } from "../config.js";
import type { Approval } from "../controls/approvals.js";
import type { ImpactAdjustment } from "../risk/detectors/types.js";
import type { CallContext, ToolInfo, ToolProfile, ToolResult } from "../types.js";

export interface PluginLogger {
  debug(msg: string, extra?: unknown): void;
  info(msg: string, extra?: unknown): void;
  warn(msg: string, extra?: unknown): void;
  error(msg: string, extra?: unknown): void;
}

// ---- detectors and profilers -----------------------------------------------------

export interface PluginSignal {
  /** Prefixed with "<plugin>." if it isn't already. Used as the calibration key. */
  id: string;
  /** 0..1: how bad if real. */
  severity: number;
  /** 0..1: prior confidence. Calibrated against human decisions like any core signal. */
  confidence: number;
  reason: string;
  evidence?: Record<string, unknown>;
}

export interface PluginDetectorOutput {
  signals?: PluginSignal[];
  /** Only increases are applied. */
  impact?: ImpactAdjustment[];
  /** Only "hold" and "block" are applied. */
  hard?: Array<{ id: string; action: "hold" | "block"; reason: string }>;
}

/**
 * Runs on every call, synchronously, after the core detectors. Keep it fast; do slow lookups
 * in a service and cache the answer. If it throws, the call is held for a human.
 */
export interface PluginDetector {
  id: string;
  check(call: CallContext, profile: ToolProfile): PluginDetectorOutput | void;
}

/** Facts about a tool. Applied before operator overrides; can only raise risk. */
export type PluginProfiler = (tool: ToolInfo, current: ToolProfile) => Partial<Pick<ToolProfile, "impact" | "class" | "untrustedOutput" | "privateData" | "exfilSink">> & { reason?: string } | void;

// ---- routes and panels -------------------------------------------------------------

export interface RouteRequest {
  method: string;
  /** Path after /admin/api/plugins/<plugin>/, without a leading slash. */
  path: string;
  /** Values for ":name" segments in the route pattern. */
  params: Record<string, string>;
  query: URLSearchParams;
  body: unknown;
}
export interface RouteResponse { status?: number; body: unknown }
export type RouteHandler = (req: RouteRequest) => RouteResponse | unknown | Promise<RouteResponse | unknown>;

/** Data, not HTML: the dashboard renders and escapes it. */
export interface PanelData {
  title: string;
  summary?: string;
  items: Array<{ id: string; title: string; status?: string; tone?: "ok" | "warn" | "bad" | "info"; lines?: string[]; time?: number }>;
}

// ---- events ---------------------------------------------------------------------------

export interface CallEvent {
  callId: string;
  principal: string;
  sessionId: string;
  tool: string;
  outcome: string;
  decision?: string;
  risk?: number;
  confidence?: number;
}

export interface PluginEvents {
  call: (e: CallEvent) => void;
  "approval:created": (a: Approval) => void;
  "approval:resolved": (a: Approval) => void;
}

// ---- acting through the gateway ---------------------------------------------------------

export interface PluginCallOptions {
  /** Session for provenance tracking. Use one per task (e.g. per incident). */
  sessionId?: string;
  /** Your probability (0..1) that this exact call is right. Recorded, and usable in rules. */
  confidence?: number;
  /** One sentence: why. Shown to reviewers and kept in the audit log. */
  rationale?: string;
  /** Exactly-once key: a retry with the same key replays instead of re-running. */
  idempotencyKey?: string;
  /** Ask for a human even if interlock would allow the call. */
  requireApproval?: boolean;
}

export interface PluginCallResult {
  result: ToolResult;
  text: string;
  isError: boolean;
  callId?: string;
  /** What interlock did: allow, hold (still pending or approved), or block. */
  decision?: "allow" | "hold" | "block";
  /** Set when the call is waiting for a human. Retry the identical call after approval. */
  approvalId?: string;
  /** True if it is still waiting (not executed). */
  pending: boolean;
  /** True if a human or interlock refused it (not executed). */
  refused: boolean;
  risk?: number;
  confidence?: number;
}

// ---- the context a plugin gets ------------------------------------------------------------

export interface PluginContext<O = unknown> {
  readonly name: string;
  readonly options: O;
  readonly log: PluginLogger;
  readonly config: Readonly<InterlockConfig>;
  /** The principal this plugin's own tool calls run as. Restrict it with principals[].allow/deny. */
  readonly principal: string;

  addDetector(d: PluginDetector): void;
  addProfiler(p: PluginProfiler): void;
  /** Serve `METHOD /admin/api/plugins/<plugin>/<pattern>` (patterns may use ":param" segments). Admin auth applies. */
  addRoute(method: "GET" | "POST", pattern: string, handler: RouteHandler): void;
  setPanel(render: () => PanelData): void;
  on<E extends keyof PluginEvents>(event: E, handler: PluginEvents[E]): void;

  /** Tools this plugin's principal may see. */
  listTools(): ToolInfo[];
  /** Call a tool through the gateway, as this plugin's principal. Never bypasses assessment. */
  callTool(name: string, args: Record<string, unknown>, opts?: PluginCallOptions): Promise<PluginCallResult>;
  /** Resolves when the approval is decided or `ms` passes. */
  waitForApproval(approvalId: string, ms: number): Promise<Approval | undefined>;
  /** Append a record to interlock's hash-chained audit log, typed "plugin.<name>.<type>". */
  audit(type: string, data: Record<string, unknown>): void;
  /** Small JSON state, persisted in interlock's state file. */
  readonly state: { get<T>(): T | undefined; set(value: unknown): void };
}

export interface PluginInstance {
  /** Called once all plugins are set up and upstreams are connected. */
  start?(): void | Promise<void>;
  stop?(): void | Promise<void>;
  /** Status line for `interlock plugins` and the dashboard. */
  status?(): string;
}

export interface InterlockPlugin<O = unknown> {
  /** Lowercase letters, digits and dashes. */
  name: string;
  version?: string;
  description?: string;
  /**
   * Background services run in only one interlock process: the one that owns the admin port.
   * Several stdio proxies (one per agent) would otherwise each run a copy. Default true.
   */
  singleton?: boolean;
  /** Validate and fill in defaults. Throw with a clear message to refuse bad options. */
  parseOptions?(raw: unknown): O;
  setup(ctx: PluginContext<O>): void | PluginInstance | Promise<void | PluginInstance>;
}

/** Identity function that gives plugin authors type checking. */
export function definePlugin<O>(plugin: InterlockPlugin<O>): InterlockPlugin<O> {
  return plugin;
}
