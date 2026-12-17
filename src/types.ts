/** Shared types for mcp-interlock. */

export type Decision = "allow" | "hold" | "block";
export type Mode = "enforce" | "shadow";
export type Band = "low" | "mid" | "high";

/** What kind of thing a tool does. Drives its baseline impact. */
export type ToolClass = "read" | "write" | "destructive" | "exec" | "comms" | "financial";

export interface ToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

/** A tool as the proxy sees it: where it lives and what the agent calls it. */
export interface ToolInfo {
  /** Name the agent sees, e.g. "ops__restart_service". */
  exposedName: string;
  /** Upstream server name from config. */
  upstream: string;
  /** Tool name on the upstream server. */
  name: string;
  title?: string;
  description?: string;
  inputSchema: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: ToolAnnotations;
}

/** Static facts about a tool, computed once from config, annotations and its name. */
export interface ToolProfile {
  class: ToolClass;
  /** 0..1: what is at stake if a call to this tool is a mistake. */
  impact: number;
  readOnly: boolean;
  /** The tool's results are untrusted content (web pages, tickets, email bodies). */
  untrustedOutput: boolean;
  /** The tool's results contain private data (logs, customer records, files). */
  privateData: boolean;
  /** The tool can move data outside the trust boundary (messages, HTTP, shell). */
  exfilSink: boolean;
  reasons: string[];
}

/**
 * One piece of evidence that a specific call may be harmful or unintended.
 * severity answers "how bad if this is real?"; confidence answers "how likely is it real?".
 */
export interface Signal {
  /** Stable id used for calibration, e.g. "args.shell.pipe_to_shell". */
  id: string;
  /** Detector family. Signals in one family are treated as correlated; across families, as independent. */
  family: string;
  severity: number;
  /** Calibrated confidence (after learning from human decisions). */
  confidence: number;
  /** Confidence before calibration. */
  prior: number;
  reason: string;
  evidence?: Record<string, unknown>;
}

export interface HardRuleHit {
  id: string;
  action: Decision;
  reason: string;
}

export interface Assessment {
  profile: ToolProfile;
  /** Baseline impact after argument-based adjustments (production target, wildcards, ...). */
  impact: number;
  impactReasons: string[];
  /** max(impact, worst signal severity). */
  risk: number;
  /** Probability the risk is real: noisy-OR across independent detector families. */
  confidence: number;
  zone: { risk: Band; confidence: Band };
  signals: Signal[];
  hardRules: HardRuleHit[];
  decision: Decision;
  /** Allowed, but worth a look in the audit log. */
  flagged: boolean;
  reasons: string[];
}

export interface CallContext {
  callId: string;
  principal: string;
  sessionId: string;
  tool: ToolInfo;
  args: Record<string, unknown>;
  now: number;
  /** Self-reported by the agent via _meta. Untrusted until calibrated against an eval set. */
  agentConfidence?: number;
}

/** Minimal shape of an MCP tool result. */
export interface ToolResult {
  content: Array<{ type: string; text?: string; [k: string]: unknown }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
  _meta?: Record<string, unknown>;
  [k: string]: unknown;
}

export const META_PREFIX = "interlock";
export const META_IDEMPOTENCY_KEY = `${META_PREFIX}/idempotency-key`;
export const META_DECISION = `${META_PREFIX}/decision`;
/** Optional: the agent's own confidence (0..1) in this call. Rules can gate on it once it has been measured. */
export const META_AGENT_CONFIDENCE = `${META_PREFIX}/agent-confidence`;
export const META_AGENT_RATIONALE = `${META_PREFIX}/agent-rationale`;
/** Optional: `true` asks for a human even when interlock would allow the call. A caller may always tighten. */
export const META_REQUIRE_APPROVAL = `${META_PREFIX}/require-approval`;
