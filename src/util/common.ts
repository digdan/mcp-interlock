import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

export const clamp = (v: number, lo = 0, hi = 1): number => Math.min(hi, Math.max(lo, v));
export const round = (v: number, d = 3): number => Math.round(v * 10 ** d) / 10 ** d;

export function sha256(input: string): string {
  return createHash("sha256").update(input).digest("hex");
}

/** Short, URL-safe, human-typeable id (for approvals). */
export function shortId(prefix = ""): string {
  const alphabet = "abcdefghjkmnpqrstuvwxyz23456789";
  const bytes = randomBytes(8);
  let out = "";
  for (const b of bytes) out += alphabet[b % alphabet.length];
  return prefix + out;
}

export function safeEqualHex(a: string, b: string): boolean {
  const ab = Buffer.from(a, "hex");
  const bb = Buffer.from(b, "hex");
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

/** Deterministic JSON with sorted keys, for hashing and idempotency keys. */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortKeys(value));
}

function sortKeys(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(v as Record<string, unknown>).sort()) out[k] = sortKeys((v as Record<string, unknown>)[k]);
    return out;
  }
  return v;
}

const globCache = new Map<string, RegExp>();
export function globToRegExp(glob: string): RegExp {
  let re = globCache.get(glob);
  if (!re) {
    const body = glob.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".");
    re = new RegExp(`^${body}$`, "i");
    globCache.set(glob, re);
  }
  return re;
}

export function globMatch(glob: string | string[] | undefined, value: string): boolean {
  if (glob === undefined) return true;
  const list = Array.isArray(glob) ? glob : [glob];
  return list.some((g) => globToRegExp(g).test(value));
}

/** Visit every string inside a JSON value, with its dotted path. */
export function walkStrings(value: unknown, visit: (path: string, s: string) => void, path = "", depth = 0): void {
  if (depth > 12) return;
  if (typeof value === "string") visit(path, value);
  else if (Array.isArray(value)) value.forEach((v, i) => walkStrings(v, visit, `${path}[${i}]`, depth + 1));
  else if (value && typeof value === "object")
    for (const [k, v] of Object.entries(value)) walkStrings(v, visit, path ? `${path}.${k}` : k, depth + 1);
}

/** Visit every primitive leaf with its key name and dotted path. */
export function walkLeaves(
  value: unknown,
  visit: (key: string, path: string, v: string | number | boolean) => void,
  path = "",
  key = "",
  depth = 0,
): void {
  if (depth > 12 || value === null || value === undefined) return;
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") visit(key, path, value);
  else if (Array.isArray(value)) value.forEach((v, i) => walkLeaves(v, visit, `${path}[${i}]`, key, depth + 1));
  else if (typeof value === "object")
    for (const [k, v] of Object.entries(value)) walkLeaves(v, visit, path ? `${path}.${k}` : k, k, depth + 1);
}

export function getPath(obj: unknown, path: string): unknown {
  let cur: unknown = obj;
  for (const part of path.split(".")) {
    if (cur === null || cur === undefined || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

export function parseDuration(v: string | number): number {
  if (typeof v === "number") return v;
  const m = /^(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)?$/.exec(v.trim());
  if (!m) throw new Error(`Invalid duration: ${v}`);
  const n = Number(m[1]);
  const unit = m[2] ?? "ms";
  return n * { ms: 1, s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 }[unit]!;
}

/** Logger that never touches stdout (stdout carries the MCP protocol in stdio mode). */
export const log = {
  level: (process.env.INTERLOCK_LOG ?? "info") as "debug" | "info" | "warn" | "error" | "silent",
  write(lvl: string, msg: string, extra?: unknown) {
    const order = ["debug", "info", "warn", "error", "silent"];
    if (order.indexOf(lvl) < order.indexOf(this.level)) return;
    const line = `[interlock] ${lvl.toUpperCase()} ${msg}${extra !== undefined ? " " + JSON.stringify(extra) : ""}\n`;
    process.stderr.write(line);
  },
  debug(m: string, e?: unknown) { this.write("debug", m, e); },
  info(m: string, e?: unknown) { this.write("info", m, e); },
  warn(m: string, e?: unknown) { this.write("warn", m, e); },
  error(m: string, e?: unknown) { this.write("error", m, e); },
};
