import type { HardRuleHit, Signal, ToolProfile } from "../../types.js";

export interface ImpactAdjustment {
  delta: number;
  reason: string;
}

export interface DetectorOutput {
  signals: Signal[];
  impact?: ImpactAdjustment[];
  hard?: HardRuleHit[];
  /** Facts about this specific call that override the tool's profile (e.g. a read-only shell command can't exfiltrate). */
  profilePatch?: Partial<Pick<ToolProfile, "exfilSink">>;
}

export function signal(
  id: string,
  family: string,
  severity: number,
  prior: number,
  reason: string,
  evidence?: Record<string, unknown>,
): Signal {
  return { id, family, severity, prior, confidence: prior, reason, evidence };
}
