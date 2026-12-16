/** Patterns for credential-looking strings, used for exfiltration detection and audit redaction. */
export const SECRET_PATTERNS: Array<{ id: string; re: RegExp }> = [
  { id: "aws_access_key", re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { id: "private_key", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { id: "github_token", re: /\bgh[pousr]_[A-Za-z0-9]{30,}\b/ },
  { id: "slack_token", re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/ },
  { id: "api_key", re: /\bsk-[A-Za-z0-9_-]{20,}\b/ },
  { id: "stripe_key", re: /\b(sk|rk)_live_[A-Za-z0-9]{16,}\b/ },
  { id: "jwt", re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/ },
  { id: "password_assignment", re: /\b(password|passwd|pwd)\s*[:=]\s*\S{6,}/i },
];

const SECRET_KEY_NAME = /(pass(word)?|secret|token|api[_-]?key|authorization|credential|private[_-]?key|cookie)/i;

export function findSecrets(s: string): string[] {
  return SECRET_PATTERNS.filter((p) => p.re.test(s)).map((p) => p.id);
}

/** Deep-copy a value with secret-looking keys and values masked. For logs and dashboards only. */
export function redact(value: unknown, depth = 0): unknown {
  if (depth > 12) return "[depth]";
  if (typeof value === "string") {
    let out = value;
    for (const p of SECRET_PATTERNS) out = out.replace(new RegExp(p.re.source, p.re.flags.includes("g") ? p.re.flags : p.re.flags + "g"), `[REDACTED:${p.id}]`);
    return out.length > 2000 ? out.slice(0, 2000) + `…[+${out.length - 2000} chars]` : out;
  }
  if (Array.isArray(value)) return value.slice(0, 200).map((v) => redact(v, depth + 1));
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) out[k] = SECRET_KEY_NAME.test(k) && typeof v !== "object" ? "[REDACTED]" : redact(v, depth + 1);
    return out;
  }
  return value;
}
