import type { Alert, Deploy, Evidence, FlagChange, Metrics } from "./model.js";
import type { OncallOptions, ToolRole } from "./options.js";

/** Reads one tool by role. Returns the result text, or an error. */
export type Reader = (role: ToolRole, vars?: Record<string, unknown>) => Promise<{ text: string; isError: boolean; skipped?: boolean }>;

const MAX_LOG_READS = 5;

function parseJson<T>(text: string): T | undefined {
  try {
    return JSON.parse(text) as T;
  } catch {
    const m = /[[{][\s\S]*[\]}]/.exec(text);
    if (!m) return undefined;
    try { return JSON.parse(m[0]) as T; } catch { return undefined; }
  }
}

const num = (v: unknown, d = 0) => (typeof v === "number" && Number.isFinite(v) ? v : d);

export function normalizeMetrics(raw: unknown): Record<string, Metrics> {
  const out: Record<string, Metrics> = {};
  if (!raw || typeof raw !== "object") return out;
  for (const [svc, v] of Object.entries(raw as Record<string, Record<string, unknown>>)) {
    if (!v || typeof v !== "object") continue;
    out[svc] = {
      rps: num(v.rps), p99Ms: num(v.p99Ms), errorRate: num(v.errorRate), cpuPct: num(v.cpuPct), memPct: num(v.memPct),
      restarts1h: num(v.restarts1h), replicas: num(v.replicas, 1),
      ...(typeof v.version === "string" ? { version: v.version } : {}),
      ...(typeof v.connectionsPct === "number" ? { connectionsPct: v.connectionsPct } : {}),
    };
  }
  return out;
}

/** Which thresholds a service breaches. Empty means healthy. */
export function unhealthyReasons(m: Metrics, h: OncallOptions["health"]): string[] {
  const r: string[] = [];
  if (m.errorRate > h.errorRate) r.push(`error rate ${(m.errorRate * 100).toFixed(1)}%`);
  if (m.cpuPct > h.cpuPct) r.push(`CPU ${m.cpuPct}%`);
  if (m.memPct > h.memPct) r.push(`memory ${m.memPct}%`);
  if (m.restarts1h > h.restarts1h) r.push(`${m.restarts1h} restarts in the last hour`);
  if ((m.connectionsPct ?? 0) > h.connectionsPct) r.push(`connections at ${m.connectionsPct}% of max`);
  if (m.rps === 0 && m.replicas > 0) r.push(`serving 0 rps with ${m.replicas} replica(s)`);
  return r;
}

export function healthView(metrics: Record<string, Metrics>, deps: Record<string, string[]>, h: OncallOptions["health"]): { sick: Record<string, string[]>; roots: string[] } {
  const sick: Record<string, string[]> = {};
  for (const [svc, m] of Object.entries(metrics)) {
    const r = unhealthyReasons(m, h);
    if (r.length) sick[svc] = r;
  }
  const severity = (s: string) => (metrics[s]!.errorRate || 0) * 2 + (metrics[s]!.rps === 0 ? 1 : 0) + (metrics[s]!.cpuPct > h.cpuPct ? 0.2 : 0);
  const roots = Object.keys(sick)
    .filter((s) => !(deps[s] ?? []).some((d) => d in sick))
    .sort((a, b) => severity(b) - severity(a));
  return { sick, roots };
}

/** Client with the most connections in a line like "connections by client: a=31 b=412". */
export function connectionLeader(logs: string): { leader: string; count: number; next: number } | null {
  const m = /connections by client:\s*([^\n]+)/i.exec(logs);
  if (!m) return null;
  const pairs = m[1]!.trim().split(/\s+/).map((kv) => kv.split("=")).filter((p) => p.length === 2 && /^\d+$/.test(p[1]!)).map(([k, v]) => [k!, Number(v)] as const);
  if (!pairs.length) return null;
  pairs.sort((a, b) => b[1] - a[1]);
  return { leader: pairs[0]![0], count: pairs[0]![1], next: pairs[1]?.[1] ?? 0 };
}

/**
 * Gather evidence with read-only tools: all metrics, the dependency graph, deploys and flags,
 * then logs for the alerting service and the likely roots. Every read goes through interlock.
 */
export async function gatherEvidence(read: Reader, alert: Alert, opts: OncallOptions): Promise<Evidence> {
  const gaps: string[] = [];
  const json = async <T>(role: ToolRole): Promise<T | undefined> => {
    const r = await read(role);
    if (r.skipped) return undefined;
    if (r.isError) { gaps.push(`${role}: ${r.text.split("\n")[0]!.slice(0, 120)}`); return undefined; }
    const v = parseJson<T>(r.text);
    if (v === undefined) gaps.push(`${role}: result was not JSON`);
    return v;
  };

  const metricsRaw = await json<Record<string, unknown>>("metrics");
  const metrics = normalizeMetrics(metricsRaw);
  const depsRaw = await json<Record<string, string[]>>("dependencies");
  const deps = depsRaw ?? {};
  const deploysMaybe = await json<Array<Record<string, unknown>>>("deploys");
  const deploysRaw = deploysMaybe ?? [];
  const deploys: Deploy[] = (Array.isArray(deploysRaw) ? deploysRaw : [])
    .filter((d) => typeof d.service === "string" && typeof d.version === "string")
    .map((d) => ({ service: String(d.service), version: String(d.version), minutesAgo: num(d.minutesAgo, Infinity) }));
  const flagsMaybe = await json<{ current?: Record<string, boolean>; changes?: Array<Record<string, unknown>> }>("flags");
  const flagsRaw = flagsMaybe ?? {};
  const changes: FlagChange[] = (flagsRaw.changes ?? []).filter((c) => typeof c.flag === "string").map((c) => ({
    flag: String(c.flag), enabled: Boolean(c.enabled), minutesAgo: num(c.minutesAgo, Infinity),
    ...(typeof c.owner === "string" ? { owner: c.owner } : {}), ...(typeof c.by === "string" ? { by: c.by } : {}),
  }));
  const { sick, roots } = healthView(metrics, deps, opts.health);

  const logs: Record<string, string> = {};
  const readLogs = async (svc: string) => {
    if (svc in logs || Object.keys(logs).length >= MAX_LOG_READS) return;
    if (Object.keys(metrics).length && !(svc in metrics)) return;
    const r = await read("logs", { service: svc });
    if (r.skipped) return;
    if (r.isError) gaps.push(`logs ${svc}: ${r.text.split("\n")[0]!.slice(0, 120)}`);
    logs[svc] = r.isError ? "" : r.text;
  };
  await readLogs(alert.service);
  for (const s of roots.slice(0, 3)) await readLogs(s);
  // Follow one lead: a datastore naming the client that holds its connections.
  for (const text of Object.values(logs)) {
    const lead = connectionLeader(text);
    if (lead) await readLogs(lead.leader);
  }
  if (!Object.keys(metrics).length) gaps.push("no metrics: can't tell which services are unhealthy");
  const known = { metrics: Object.keys(metrics).length > 0, dependencies: !!depsRaw, deploys: Array.isArray(deploysMaybe), flags: !!flagsMaybe };
  return { alert, metrics, deps, logs, deploys, flags: { current: flagsRaw.current ?? {}, changes }, sick, roots, gaps, known };
}
