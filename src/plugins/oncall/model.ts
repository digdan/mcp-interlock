/** Data shapes for the on-call remediation plugin. */

export interface Metrics {
  rps: number;
  p99Ms: number;
  errorRate: number;
  cpuPct: number;
  memPct: number;
  restarts1h: number;
  replicas: number;
  version?: string;
  connectionsPct?: number;
}

export interface Alert {
  /** Dedupe key: Alertmanager's fingerprint, or service + alert name. */
  key: string;
  service: string;
  name: string;
  summary: string;
  status: string;
  labels: Record<string, string>;
  source: "alertmanager" | "json" | "poll";
}

export interface Deploy { service: string; version: string; minutesAgo: number }
export interface FlagChange { flag: string; enabled: boolean; minutesAgo: number; owner?: string; by?: string }

/** Everything the plugin learned from read-only tools before diagnosing. */
export interface Evidence {
  alert: Alert;
  metrics: Record<string, Metrics>;
  deps: Record<string, string[]>;
  logs: Record<string, string>;
  deploys: Deploy[];
  flags: { current: Record<string, boolean>; changes: FlagChange[] };
  /** Services breaching a health threshold, and why. */
  sick: Record<string, string[]>;
  /** Sick services none of whose dependencies are sick: where root causes usually live. */
  roots: string[];
  /** Reads that failed or returned something unparseable. Missing evidence lowers confidence. */
  gaps: string[];
  /**
   * Which sources were actually read. An empty deploy list from a failed read is not "no recent
   * deploys": runbooks may only count an absence they observed.
   */
  known: { metrics: boolean; dependencies: boolean; deploys: boolean; flags: boolean };
}

export type Action =
  | { kind: "restart"; service: string }
  | { kind: "rollback"; service: string; from: string; to: string; deployedMinutesAgo: number }
  | { kind: "scale_up"; service: string; from: number; to: number }
  | { kind: "flag_off"; flag: string; service: string; changedMinutesAgo?: number };

export type ActionKind = Action["kind"];

export interface Hypothesis {
  /** Runbook id (or "claude:<category>" for the model diagnoser). */
  runbook: string;
  /** Short category, written so a human scanning a page knows the kind of failure. */
  category: string;
  service: string;
  cause: string;
  /** null: nothing in reach fixes it (escalate), or nothing needs fixing (resolve). */
  action: Action | null;
  disposition: "fix" | "escalate" | "resolve";
  /** 0..1 strength of the evidence for this hypothesis. */
  score: number;
  for: string[];
  against: string[];
  source: "runbooks" | "claude";
}

export interface Diagnosis {
  hypotheses: Hypothesis[];
  top: Hypothesis | null;
  /** Share of the evidence behind the top conclusion (hypotheses that agree on the action are pooled). */
  evidence: number;
  /** Evidence lead of the top conclusion over the runner-up conclusion. */
  margin: number;
  /** The top runbook's track record (Beta posterior of verified outcomes). */
  trust: number;
  /** evidence × trust, adjusted when a second diagnoser agrees or disagrees. */
  confidence: number;
  notes: string[];
}

export type GateDecision = "act" | "propose" | "page" | "resolve";

export interface GateResult {
  decision: GateDecision;
  /** 0..1: what could go wrong if the action is the wrong one. */
  damage: number;
  /** Each check, passed (✓) or failed (✗). */
  checks: string[];
  /** The main reason for the decision, in one line. */
  why: string;
}

export type IncidentStatus = "queued" | "investigating" | "acting" | "awaiting_approval" | "verifying" | "resolved" | "escalated" | "dry_run";

export interface Incident {
  id: string;
  key: string;
  alert: Alert;
  status: IncidentStatus;
  sessionId: string;
  openedAt: number;
  updatedAt: number;
  closedAt?: number;
  diagnosis?: Diagnosis;
  gate?: GateResult;
  action?: {
    kind: ActionKind;
    tool: string;
    args: Record<string, unknown>;
    confidence: number;
    requiredApproval: boolean;
    callId?: string;
    approvalId?: string;
    result?: "executed" | "pending" | "approved" | "denied" | "expired" | "blocked" | "error";
    detail?: string;
  };
  verification?: { healthy: boolean; checks: number; stillSick: string[] };
  outcome?: "auto_resolved" | "approved_fix" | "fix_failed" | "escalated" | "resolved_noise" | "dry_run";
  /** Set when a human labels the diagnosis after the fact. */
  feedback?: { correct: boolean; note?: string; by?: string };
  timeline: Array<{ t: number; msg: string }>;
}
