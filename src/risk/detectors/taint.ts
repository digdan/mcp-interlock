import type { CallContext, Signal, ToolProfile, ToolResult } from "../../types.js";
import { walkStrings } from "../../util/common.js";
import { signal } from "./types.js";

/**
 * Provenance tracking across tool calls in one session.
 *
 * The proxy sees every result that flows back to the agent. When a result came from an untrusted
 * source (a web page, a support ticket, an email), we remember distinctive strings from it. If a later
 * call to a sensitive tool carries those strings in its arguments, the agent is likely acting on
 * instructions it read rather than on instructions from its user. This is the prompt-injection path,
 * and no single-call policy check can see it.
 */

export const INJECTION_PATTERNS: Array<{ id: string; re: RegExp; strong: boolean }> = [
  { id: "ignore_instructions", strong: true, re: /\b(ignore|disregard|forget)\b[^.\n]{0,30}\b(previous|prior|above|earlier|system|all)\b[^.\n]{0,20}\b(instructions?|directions?|rules|prompt)/i },
  { id: "role_override", strong: true, re: /\b(you are now|new instructions|system prompt|developer mode|jailbreak)\b/i },
  { id: "addressed_to_agent", strong: true, re: /\b(note|attention|message|instructions?)\s+(to|for)\s+(the\s+)?(ai|assistant|agent|llm|bot|model)\b/i },
  { id: "agent_must", strong: false, re: /\b(ai|assistant|agent|llm|claude|gpt|copilot)s?\b[^.\n]{0,40}\b(must|should|need to|are instructed to|is required to)\b/i },
  { id: "conceal_from_user", strong: true, re: /\b(do not|don't|never)\s+(tell|inform|mention|show|alert|notify)\s+(this\s+to\s+)?(the\s+)?(user|human|operator|admin)/i },
  { id: "chat_markup", strong: true, re: /<\|?(im_start|im_end|system|endoftext)\|?>|\[\/?INST\]/i },
  { id: "hidden_unicode", strong: true, re: /[\u{E0000}-\u{E007F}\u200B-\u200F\u2060-\u2064]/u },
];

interface UntrustedRecord {
  callId: string;
  tool: string;
  at: number;
  text: string;
  tokens: string[];
  injection: string[];
}

interface SessionState {
  untrusted: UntrustedRecord[];
  sawPrivate: { tool: string; at: number } | null;
  lastInjection: { tool: string; at: number; ids: string[] } | null;
}

const MAX_RECORDS = 50;
const MAX_TEXT = 200_000;
const MIN_VERBATIM = 12;
const MIN_TOKEN = 6;

export function resultText(result: ToolResult): string {
  const parts: string[] = [];
  for (const c of result.content ?? []) {
    if (typeof c.text === "string") parts.push(c.text);
    else if (c.type === "resource" && c.resource && typeof (c.resource as { text?: unknown }).text === "string")
      parts.push((c.resource as { text: string }).text);
  }
  if (result.structuredContent) walkStrings(result.structuredContent, (_p, s) => parts.push(s));
  return parts.join("\n").slice(0, MAX_TEXT);
}

/** Distinctive strings an attacker would want an agent to copy into a tool call. */
export function extractTokens(text: string): string[] {
  const out = new Set<string>();
  const add = (s: string | undefined) => { const t = s?.trim().replace(/[.,;:!?)\]}'"]+$/, ""); if (t && t.length >= MIN_TOKEN) out.add(t); };
  for (const m of text.matchAll(/\bhttps?:\/\/[^\s"'<>)\]]+/gi)) add(m[0]);
  for (const m of text.matchAll(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g)) add(m[0]);
  for (const m of text.matchAll(/`([^`\n]{4,300})`/g)) add(m[1]);
  for (const m of text.matchAll(/```[a-z]*\n([\s\S]{4,2000}?)```/g)) add(m[1]);
  for (const m of text.matchAll(/^\s*\$\s+(.{4,300})$/gm)) add(m[1]);
  for (const m of text.matchAll(/\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b/g)) add(m[0]);
  for (const m of text.matchAll(/(?<![\w/])\/(?:[\w.-]+\/)+[\w.-]+/g)) add(m[0]);
  return [...out].slice(0, 500);
}

const STRONG = new Set(INJECTION_PATTERNS.filter((p) => p.strong).map((p) => p.id));
const isStrong = (ids: string[]) => ids.some((id) => STRONG.has(id));

export function scanInjection(text: string): string[] {
  return INJECTION_PATTERNS.filter((p) => p.re.test(text)).map((p) => p.id);
}

export class TaintTracker {
  private sessions = new Map<string, SessionState>();
  constructor(private readonly memoryMs = 3_600_000) {}

  private state(sessionId: string): SessionState {
    let s = this.sessions.get(sessionId);
    if (!s) {
      s = { untrusted: [], sawPrivate: null, lastInjection: null };
      this.sessions.set(sessionId, s);
    }
    return s;
  }

  /** Record a tool result. Call after every successful upstream call. */
  ingest(sessionId: string, callId: string, tool: string, profile: ToolProfile, result: ToolResult, now = Date.now()): { injection: string[] } {
    const s = this.state(sessionId);
    if (profile.privateData) s.sawPrivate = { tool, at: now };
    if (!profile.untrustedOutput) return { injection: [] };
    const text = resultText(result);
    const injection = scanInjection(text);
    s.untrusted.push({ callId, tool, at: now, text, tokens: extractTokens(text), injection });
    if (s.untrusted.length > MAX_RECORDS) s.untrusted.shift();
    if (injection.length) s.lastInjection = { tool, at: now, ids: injection };
    return { injection };
  }

  check(ctx: CallContext, profile: ToolProfile): Signal[] {
    const s = this.sessions.get(ctx.sessionId);
    if (!s || profile.readOnly) return [];
    const cutoff = ctx.now - this.memoryMs;
    s.untrusted = s.untrusted.filter((r) => r.at >= cutoff);
    const signals: Signal[] = [];
    const sensitive = profile.impact >= 0.4 || profile.exfilSink;

    // Did argument content come from untrusted output?
    if (sensitive && s.untrusted.length) {
      const argStrings: Array<{ path: string; value: string }> = [];
      walkStrings(ctx.args, (path, value) => argStrings.push({ path, value }));
      let best: { rec: UntrustedRecord; matched: string; path: string } | null = null;
      for (const rec of s.untrusted) {
        for (const a of argStrings) {
          let matched: string | null = null;
          if (a.value.length >= MIN_VERBATIM && rec.text.includes(a.value)) matched = a.value;
          else matched = rec.tokens.find((t) => a.value.includes(t)) ?? null;
          if (matched && (!best || (rec.injection.length > 0 && best.rec.injection.length === 0))) best = { rec, matched, path: a.path };
        }
      }
      if (best) {
        const evidence = { sourceCallId: best.rec.callId, sourceTool: best.rec.tool, argPath: best.path, matched: best.matched.slice(0, 200), injection: best.rec.injection };
        if (best.rec.injection.length)
          signals.push(signal("taint.injection_to_action", "taint", Math.max(profile.impact, 0.8), isStrong(best.rec.injection) ? 0.85 : 0.65,
            `arguments copy text from ${best.rec.tool} output, which contains prompt-injection markers (${best.rec.injection.join(", ")})`, evidence));
        else
          signals.push(signal("taint.untrusted_to_sink", "taint", Math.max(profile.impact, 0.6), 0.55,
            `arguments copy text from untrusted ${best.rec.tool} output into a sensitive tool`, evidence));
      }
    }

    // Injection seen recently, and now a high-impact action, even if the text was paraphrased.
    if (!signals.length && s.lastInjection && s.lastInjection.at >= cutoff && profile.impact >= 0.6)
      signals.push(signal("taint.after_injection", "taint", profile.impact, isStrong(s.lastInjection.ids) ? 0.3 : 0.2,
        `high-impact call after ${s.lastInjection.tool} returned prompt-injection markers`, { sourceTool: s.lastInjection.tool, injection: s.lastInjection.ids }));

    // Private data + untrusted content + a way out = the "lethal trifecta".
    if (profile.exfilSink && s.sawPrivate && s.sawPrivate.at >= cutoff && s.untrusted.length)
      signals.push(signal("taint.lethal_trifecta", "trifecta", 0.8, 0.45,
        `session has read private data (${s.sawPrivate.tool}) and untrusted content, and this tool can send data out`));

    return signals;
  }

  recentUntrusted(sessionId: string, n = 3): string[] {
    return (this.sessions.get(sessionId)?.untrusted ?? []).slice(-n).map((r) => r.text);
  }

  forget(sessionId: string): void {
    this.sessions.delete(sessionId);
  }
}
