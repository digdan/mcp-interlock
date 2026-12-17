import type { InterlockConfig, ToolOverride, UpstreamConfig } from "../config.js";
import type { PluginProfiler } from "../plugins/types.js";
import type { ToolClass, ToolInfo, ToolProfile } from "../types.js";
import { clamp, globMatch, log } from "../util/common.js";

/** Baseline impact for each class: what's at stake if a call of this kind is a mistake. */
export const CLASS_IMPACT: Record<ToolClass, number> = {
  read: 0.1,
  write: 0.45,
  comms: 0.5,
  exec: 0.7,
  destructive: 0.8,
  financial: 0.85,
};

const VERBS: Record<Exclude<ToolClass, "read">, string[]> = {
  financial: ["pay", "payout", "transfer", "charge", "refund", "withdraw", "wire", "purchase", "buy", "sell", "trade", "invoice"],
  destructive: ["delete", "del", "drop", "destroy", "purge", "truncate", "terminate", "wipe", "remove", "rm", "erase", "revoke", "kill", "uninstall", "reset", "nuke"],
  exec: ["exec", "execute", "run", "shell", "eval", "command", "cmd", "script", "bash", "sh", "ssh", "sql", "spawn", "invoke"],
  comms: ["send", "email", "mail", "post", "publish", "share", "notify", "message", "msg", "tweet", "comment", "reply", "invite", "broadcast", "dm", "webhook"],
  write: [
    "create", "update", "write", "set", "put", "patch", "edit", "restart", "reboot", "scale", "deploy", "rollback",
    "merge", "move", "rename", "upload", "insert", "apply", "enable", "disable", "add", "assign", "approve", "close",
    "open", "start", "stop", "pause", "resume", "sync", "commit", "push", "save", "modify", "change", "grant", "configure",
  ],
};
const READ_VERBS = new Set([
  "get", "list", "read", "search", "describe", "fetch", "query", "find", "show", "view", "status", "lookup", "inspect",
  "count", "log", "logs", "check", "browse", "download", "explain", "diff", "preview", "summarize", "lint", "validate", "ping",
]);

/** Split "restartService", "delete-namespace", "ops.run_shell" into lowercase tokens. */
export function tokenize(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((t) => t.toLowerCase());
}

function classFromName(name: string): { cls: ToolClass | null; token?: string } {
  const tokens = tokenize(name);
  let best: { cls: ToolClass; token: string } | null = null;
  for (const t of tokens) {
    for (const [cls, verbs] of Object.entries(VERBS) as Array<[Exclude<ToolClass, "read">, string[]]>) {
      if (verbs.includes(t) && (!best || CLASS_IMPACT[cls] > CLASS_IMPACT[best.cls])) best = { cls, token: t };
    }
  }
  if (best) return best;
  const readToken = tokens.find((t) => READ_VERBS.has(t));
  return readToken ? { cls: "read", token: readToken } : { cls: null };
}

/**
 * Compute a tool's static profile. Operator overrides win over plugins, plugins over annotations,
 * annotations over name heuristics. Plugins can only raise a tool's risk.
 */
export function profileTool(
  tool: ToolInfo,
  cfg: InterlockConfig,
  upstream?: UpstreamConfig,
  profilers: Array<{ plugin: string; fn: PluginProfiler }> = [],
): ToolProfile {
  const reasons: string[] = [];
  const fromName = classFromName(tool.name);
  let cls: ToolClass;
  let impact: number;
  if (fromName.cls) {
    cls = fromName.cls;
    impact = CLASS_IMPACT[cls];
    reasons.push(`name verb "${fromName.token}" → ${cls}`);
  } else {
    cls = "write";
    impact = 0.35;
    reasons.push("unrecognized tool name → assumed moderate-impact write");
  }

  const a = tool.annotations ?? {};
  if (a.destructiveHint === true && CLASS_IMPACT[cls] < CLASS_IMPACT.destructive) {
    cls = "destructive";
    impact = Math.max(impact, 0.75);
    reasons.push("annotation destructiveHint");
  }
  if (a.readOnlyHint === true) {
    if (upstream?.trustAnnotations) {
      cls = "read";
      impact = Math.min(impact, 0.15);
      reasons.push("annotation readOnlyHint (trusted upstream)");
    } else if (cls !== "read") {
      reasons.push("ignored readOnlyHint: upstream annotations not trusted");
    }
  }
  if (a.idempotentHint === false && cls !== "read") {
    impact += 0.05;
    reasons.push("annotation: not idempotent");
  }

  let untrustedOutput = !!upstream?.untrustedOutput || a.openWorldHint === true;
  if (a.openWorldHint === true) reasons.push("annotation openWorldHint → output treated as untrusted");
  let privateData = !!upstream?.privateData;
  let exfilSink = cls === "comms" || cls === "exec" || (a.openWorldHint === true && cls !== "read");

  // Plugins: tighten only.
  for (const { plugin, fn } of profilers) {
    let patch: ReturnType<PluginProfiler>;
    try {
      patch = fn(tool, { class: cls, impact: clamp(impact), readOnly: cls === "read", untrustedOutput, privateData, exfilSink, reasons: [...reasons] });
    } catch (e) {
      log.warn(`plugin ${plugin} profiler failed on ${tool.exposedName}: ${(e as Error).message}`);
      continue;
    }
    if (!patch) continue;
    const before = { cls, impact };
    if (patch.class && CLASS_IMPACT[patch.class] > CLASS_IMPACT[cls]) {
      cls = patch.class;
      impact = Math.max(impact, CLASS_IMPACT[cls]);
      if (cls === "comms" || cls === "exec") exfilSink = true;
    }
    if (typeof patch.impact === "number" && patch.impact > impact) impact = patch.impact;
    if (patch.untrustedOutput) untrustedOutput = true;
    if (patch.privateData) privateData = true;
    if (patch.exfilSink) exfilSink = true;
    if (cls !== before.cls || impact !== before.impact || patch.untrustedOutput || patch.privateData || patch.exfilSink)
      reasons.push(`plugin ${plugin}${patch.reason ? `: ${patch.reason}` : ""}`);
  }

  // Operator overrides, in config order (later globs win).
  const merged: ToolOverride = {};
  for (const [glob, o] of Object.entries(cfg.tools)) if (globMatch(glob, tool.exposedName)) Object.assign(merged, o);
  if (merged.class) {
    cls = merged.class;
    impact = CLASS_IMPACT[cls];
    exfilSink = cls === "comms" || cls === "exec";
    reasons.push(`config class ${cls}`);
  }
  if (merged.impact !== undefined) {
    impact = merged.impact;
    reasons.push(`config impact ${merged.impact}`);
  }
  if (merged.untrustedOutput !== undefined) untrustedOutput = merged.untrustedOutput;
  if (merged.privateData !== undefined) privateData = merged.privateData;
  if (merged.exfilSink !== undefined) exfilSink = merged.exfilSink;

  return { class: cls, impact: clamp(impact), readOnly: cls === "read", untrustedOutput, privateData, exfilSink, reasons };
}

export function isHidden(tool: ToolInfo, cfg: InterlockConfig): boolean {
  let hidden = false;
  for (const [glob, o] of Object.entries(cfg.tools)) if (globMatch(glob, tool.exposedName) && o.hidden !== undefined) hidden = o.hidden;
  return hidden;
}
