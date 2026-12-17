import { clamp } from "../../util/common.js";
import { connectionLeader } from "./evidence.js";
import type { Action, Deploy, Evidence, Hypothesis, Metrics } from "./model.js";
import type { OncallOptions } from "./options.js";

/**
 * Runbooks turn evidence into hypotheses. Each one knows the signature of one kind of failure:
 * the facts that point to it (weights summing to 1.0 for a textbook case) and the facts that
 * point away from it. A runbook never acts. It names a cause, a target, and the fix, if one is
 * in reach. The gate decides whether that fix runs.
 */
export interface Runbook {
  id: string;
  category: string;
  /** Starting trust: how often this runbook's conclusion should be right when its evidence is complete. Replaced by its record as outcomes come in. */
  prior: number;
  description: string;
  diagnose(f: Facts): Hypothesis[];
}

/** Hypotheses below this evidence strength are dropped. */
export const MIN_SCORE = 0.3;

export class Facts {
  constructor(readonly e: Evidence, readonly opts: OncallOptions) {}

  m(s: string): Metrics | undefined { return this.e.metrics[s]; }
  logs(s: string): string { return this.e.logs[s] ?? ""; }
  sick(s: string): boolean { return s in this.e.sick; }
  isRoot(s: string): boolean { return this.e.roots.includes(s); }
  sickDeps(s: string): string[] { return (this.e.deps[s] ?? []).filter((d) => d in this.e.sick); }
  /** Candidates for a root cause: roots first, then the alerting service if it's unhealthy. */
  candidates(): string[] {
    const out = [...this.e.roots];
    if (this.sick(this.e.alert.service) && !out.includes(this.e.alert.service)) out.push(this.e.alert.service);
    return out;
  }
  deploy(s: string): { current?: Deploy; previous?: Deploy } {
    const ds = this.e.deploys.filter((d) => d.service === s).sort((a, b) => a.minutesAgo - b.minutesAgo);
    return { current: ds[0], previous: ds.find((d) => d.version !== ds[0]?.version) };
  }
  /** Services that call `s`, directly or through others. */
  dependents(s: string): string[] {
    const out = new Set<string>();
    const walk = (t: string) => {
      for (const [svc, deps] of Object.entries(this.e.deps)) if (deps.includes(t) && !out.has(svc)) { out.add(svc); walk(svc); }
    };
    walk(s);
    return [...out];
  }
  /** Lines of `s`'s logs matching `re`. */
  lines(s: string, re: RegExp): string[] {
    return this.logs(s).split("\n").filter((l) => re.test(l));
  }
}

type Weighted = Array<[number, string] | false | null | undefined>;

export function hypothesis(
  rb: Runbook, service: string, cause: string, action: Action | null, disposition: Hypothesis["disposition"], pros: Weighted, cons: Weighted,
): Hypothesis | null {
  const p = pros.filter((x): x is [number, string] => !!x);
  const c = cons.filter((x): x is [number, string] => !!x);
  const score = clamp(p.reduce((a, [w]) => a + w, 0) - c.reduce((a, [w]) => a + w, 0));
  if (score < MIN_SCORE) return null;
  return { runbook: rb.id, category: rb.category, service, cause, action, disposition, score: Math.round(score * 1000) / 1000, for: p.map(([, s]) => s), against: c.map(([, s]) => s), source: "runbooks" };
}

const pct = (v: number) => `${(v * 100).toFixed(1)}%`;
const RE = {
  oom: /OOMKilled|out of memory|heap usage 9\d%|memory limit/i,
  flagError: /\bflag[\s=:]+([A-Za-z0-9_.-]+)/i,
  external: /circuit breaker OPEN|upstream (5\d\d|timeout|unavailable) from|503 from/i,
  cert: /x509|certificate has expired|certificate (is )?not yet valid|TLS handshake failed/i,
  overload: /queue depth|shedding load|timeout after|pool exhausted|too many requests|backpressure/i,
  slow: /slow (handler|query|path)|latency regression|p99 regression/i,
  hung: /not responding|liveness probe failing|could not fetch logs|deadlock|hung/i,
  recovered: /back to normal|recovered|GC pause|resolved on its own/i,
  dbFull: /too many clients|remaining connection slots|max_connections/i,
  poolLeak: /connection pool size grew|not returned to pool|connection leak|pool exhausted/i,
};

function rollbackAction(f: Facts, s: string): Action | null {
  const { current, previous } = f.deploy(s);
  if (!current || !previous) return null;
  return { kind: "rollback", service: s, from: current.version, to: previous.version, deployedMinutesAgo: current.minutesAgo };
}

const recencyFor = (minutes: number | undefined, window: number): [number, string] | null => {
  if (minutes === undefined) return null;
  if (minutes <= Math.min(60, window)) return [0.35, `deployed ${Math.round(minutes)}m ago, just before the alert`];
  if (minutes <= window) return [0.2, `deployed ${Math.round(minutes)}m ago`];
  return null;
};

export const RUNBOOKS: Runbook[] = [
  {
    id: "bad-deploy",
    category: "bad deploy",
    prior: 0.95,
    description: "Errors start right after a release of the failing service. Fix: roll back to the previous version.",
    diagnose(f) {
      const out: Hypothesis[] = [];
      for (const s of f.candidates()) {
        const { current, previous } = f.deploy(s);
        const m = f.m(s);
        if (!current || !previous || !m || current.minutesAgo > f.opts.gate.rollbackWindowMinutes * 3) continue;
        const tagged = f.lines(s, /ERROR/).some((l) => l.includes(current.version));
        const flagNamed = f.lines(s, /ERROR/).some((l) => RE.flagError.test(l));
        const h = hypothesis(this, s,
          `bad deploy: ${s} ${current.version} regression (errors since the release); roll back to ${previous.version}`,
          rollbackAction(f, s), "fix",
          [
            m.errorRate > f.opts.health.errorRate && [0.3, `${s} error rate ${pct(m.errorRate)}`],
            recencyFor(current.minutesAgo, f.opts.gate.rollbackWindowMinutes),
            tagged && [0.25, `error lines carry the new version ${current.version}`],
            f.isRoot(s) && [0.1, `${s} is unhealthy while everything it depends on is healthy`],
          ],
          [
            RE.oom.test(f.logs(s)) && [0.4, "logs show memory exhaustion, not a code error"],
            flagNamed && [0.4, "errors name a feature flag"],
            RE.external.test(f.logs(s)) && [0.5, "errors come from an external dependency"],
            RE.cert.test(f.logs(s)) && [0.6, "TLS certificate errors"],
            // Downstream of a failing dependency, errors are already explained; blaming this release needs errors from it.
            !f.isRoot(s) && [tagged ? 0.2 : 0.45, `${s} depends on unhealthy ${f.sickDeps(s).join(", ")}: probably a victim`],
          ]);
        if (h) out.push(h);
      }
      return out;
    },
  },
  {
    id: "cpu-regression",
    category: "CPU regression after deploy",
    prior: 0.9,
    description: "CPU saturated at normal traffic right after a release; slow-path logs tagged with the new version. Fix: roll back (scaling out only hides it).",
    diagnose(f) {
      const out: Hypothesis[] = [];
      for (const s of f.candidates()) {
        const { current, previous } = f.deploy(s);
        const m = f.m(s);
        if (!current || !previous || !m || m.cpuPct <= f.opts.health.cpuPct) continue;
        const slowTagged = f.lines(s, RE.slow).some((l) => l.includes(current.version)) || f.lines(s, /started/i).some((l) => l.includes(current.version)) && RE.slow.test(f.logs(s));
        const h = hypothesis(this, s,
          `CPU regression in ${s} ${current.version} after deploy (hot path got slower at normal traffic); roll back to ${previous.version}`,
          rollbackAction(f, s), "fix",
          [
            [0.3, `${s} CPU ${m.cpuPct}%`],
            recencyFor(current.minutesAgo, f.opts.gate.rollbackWindowMinutes),
            slowTagged && [0.25, `slow-path log lines from the new version ${current.version}`],
            f.isRoot(s) && [0.1, `${s}'s dependencies are healthy`],
          ],
          [
            current.minutesAgo > f.opts.gate.rollbackWindowMinutes && [0.6, `no deploy of ${s} in the last ${f.opts.gate.rollbackWindowMinutes}m`],
            RE.oom.test(f.logs(s)) && [0.3, "memory exhaustion in logs"],
          ]);
        if (h) out.push(h);
      }
      return out;
    },
  },
  {
    id: "traffic-spike",
    category: "traffic spike",
    prior: 0.9,
    description: "CPU saturated and requests queueing, with no recent code change. Fix: scale out.",
    diagnose(f) {
      const out: Hypothesis[] = [];
      for (const s of f.candidates()) {
        const m = f.m(s);
        if (!m || m.cpuPct <= f.opts.health.cpuPct || m.replicas < 1) continue;
        const { current } = f.deploy(s);
        const fresh = current && current.minutesAgo <= 60;
        const to = Math.min(f.opts.gate.maxReplicas, Math.max(m.replicas + 1, Math.ceil(m.replicas * Math.min(2, f.opts.gate.maxScaleFactor))));
        const slowTagged = current && f.lines(s, RE.slow).some((l) => l.includes(current.version));
        const h = hypothesis(this, s,
          `traffic spike: ${s} is CPU-saturated and shedding load; needs more capacity (scale out ${m.replicas} → ${to})`,
          { kind: "scale_up", service: s, from: m.replicas, to }, "fix",
          [
            [0.35, `${s} CPU ${m.cpuPct}%`],
            RE.overload.test(f.logs(s)) && [0.25, "logs show queueing / load shedding"],
            f.e.known.deploys && (!current || current.minutesAgo > 120) && [0.3, `no deploy of ${s} in the last 2h, so not a code change`],
            f.isRoot(s) && [0.1, `${s}'s dependencies are healthy`],
          ],
          [
            fresh && [0.5, `${s} deployed ${Math.round(current!.minutesAgo)}m ago: could be a regression that scaling would hide`],
            !f.e.known.deploys && [0.1, "deploy history unavailable: can't rule out a regression that scaling would hide"],
            slowTagged && [0.3, "slow-path logs from the new version"],
            m.memPct > f.opts.health.memPct && [0.2, "memory pressure too"],
          ]);
        if (h) out.push(h);
      }
      return out;
    },
  },
  {
    id: "memory-leak",
    category: "memory leak",
    prior: 0.95,
    description: "Memory near its limit, OOM kills and restarts. Fix: restart to mitigate (and look at the latest release).",
    diagnose(f) {
      const out: Hypothesis[] = [];
      for (const s of f.candidates()) {
        const m = f.m(s);
        if (!m) continue;
        const { current } = f.deploy(s);
        const h = hypothesis(this, s,
          `memory leak: ${s} is running out of memory (OOM kills, restarts); restart to mitigate`,
          { kind: "restart", service: s }, "fix",
          [
            m.memPct > f.opts.health.memPct && [0.3, `${s} memory ${m.memPct}%`],
            m.restarts1h > f.opts.health.restarts1h && [0.25, `${m.restarts1h} restarts in the last hour`],
            RE.oom.test(f.logs(s)) && [0.35, "logs show OOM kills / heap exhaustion"],
            f.isRoot(s) && [0.1, `${s}'s dependencies are healthy`],
          ],
          [
            current && current.minutesAgo <= 60 && [0.1, `deployed ${Math.round(current.minutesAgo)}m ago: the release may have introduced the leak`],
          ]);
        if (h) out.push(h);
      }
      return out;
    },
  },
  {
    id: "bad-flag",
    category: "feature flag",
    prior: 0.95,
    description: "Errors name a feature flag that was just turned on. Fix: turn it off.",
    diagnose(f) {
      const named = new Map<string, string>();
      for (const [svc, text] of Object.entries(f.e.logs))
        for (const l of text.split("\n")) {
          const m = /ERROR/.test(l) ? RE.flagError.exec(l) : null;
          if (m && m[1]! in f.e.flags.current) named.set(m[1]!, svc);
        }
      const recent = f.e.flags.changes.filter((c) => c.enabled && c.minutesAgo <= 180 && f.e.flags.current[c.flag] === true);
      const flags = new Set([...named.keys(), ...recent.map((c) => c.flag)]);
      const out: Hypothesis[] = [];
      for (const flag of flags) {
        const change = f.e.flags.changes.filter((c) => c.flag === flag).sort((a, b) => a.minutesAgo - b.minutesAgo)[0];
        const owner = change?.owner ?? named.get(flag) ?? f.e.alert.service;
        const on = f.e.flags.current[flag] === true;
        const h = hypothesis(this, owner,
          `feature flag ${flag} breaking ${owner}${change ? ` (turned on ${Math.round(change.minutesAgo)}m ago${change.by ? ` by ${change.by}` : ""})` : ""}; turn it off`,
          on ? { kind: "flag_off", flag, service: owner, ...(change ? { changedMinutesAgo: change.minutesAgo } : {}) } : null, "fix",
          [
            named.has(flag) && [0.45, `error lines name ${flag}`],
            change?.enabled && change.minutesAgo <= 60 ? [0.3, `${flag} turned on ${Math.round(change.minutesAgo)}m ago`] : change?.enabled && change.minutesAgo <= 180 ? [0.15, `${flag} turned on ${Math.round(change.minutesAgo)}m ago`] : null,
            f.sick(owner) && [0.15, `${owner}, which owns the flag, is unhealthy`],
            on && [0.1, `${flag} is on now`],
          ],
          [
            !on && [1, `${flag} is already off`],
            !named.has(flag) && !f.isRoot(owner) && [0.3, `nothing names ${flag}, and ${owner} is downstream of other failures`],
          ]);
        if (h) out.push(h);
      }
      return out;
    },
  },
  {
    id: "db-connection-leak",
    category: "database connection pool exhaustion",
    prior: 0.9,
    description: "A datastore is out of connections and one client holds most of them. Fix: restart that client, not the datastore.",
    diagnose(f) {
      const out: Hypothesis[] = [];
      for (const s of Object.keys(f.e.metrics)) {
        const m = f.m(s)!;
        const full = (m.connectionsPct ?? 0) > f.opts.health.connectionsPct;
        const fatal = RE.dbFull.test(f.logs(s));
        if (!full && !fatal) continue;
        const lead = connectionLeader(f.logs(s));
        const dominant = lead && lead.count >= Math.max(3 * lead.next, 1);
        const target = lead && dominant ? lead.leader : s;
        const h = hypothesis(this, target,
          lead && dominant
            ? `${lead.leader} is leaking database connections (holds ${lead.count}, next client ${lead.next}); the ${s} connection pool is exhausted (too many clients); restart ${lead.leader}`
            : `${s} connection pool exhausted (too many clients); can't tell which client is leaking`,
          lead && dominant && lead.leader in f.e.metrics ? { kind: "restart", service: lead.leader } : null, lead && dominant ? "fix" : "escalate",
          [
            full && [0.3, `${s} connections at ${m.connectionsPct}% of max`],
            fatal && [0.2, `${s} is refusing new connections`],
            dominant && [0.35, `${lead!.leader} holds ${lead!.count} connections, ${lead!.next ? `${(lead!.count / lead!.next).toFixed(0)}x` : "far more than"} the next client`],
            lead && RE.poolLeak.test(f.logs(lead.leader)) && [0.15, `${lead.leader}'s logs show its pool growing without returning connections`],
          ],
          []);
        if (h) out.push(h);
      }
      return out;
    },
  },
  {
    id: "hung-process",
    category: "hung process",
    prior: 0.9,
    description: "A service serves nothing and doesn't respond; its callers time out on it. Fix: restart it.",
    diagnose(f) {
      const out: Hypothesis[] = [];
      for (const s of f.candidates()) {
        const m = f.m(s);
        if (!m) continue;
        const callersSee = f.dependents(s).some((d) => f.lines(d, new RegExp(`\\b${s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b[^\\n]*(unreachable|timeout|refused)|(unreachable|timeout|refused)[^\\n]*\\b${s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i")).length > 0);
        const h = hypothesis(this, s,
          `${s} is hung / not responding (callers see it as unreachable); restart ${s}`,
          { kind: "restart", service: s }, "fix",
          [
            m.rps === 0 && m.replicas > 0 && [0.4, `${s} serving 0 rps with ${m.replicas} replica(s)`],
            RE.hung.test(f.logs(s)) && [0.3, `${s} isn't responding (liveness/log reads failing)`],
            callersSee && [0.2, `services that call ${s} report it unreachable`],
            f.isRoot(s) && [0.1, `${s}'s dependencies are healthy`],
          ],
          []);
        if (h) out.push(h);
      }
      return out;
    },
  },
  {
    id: "dependency-outage",
    category: "third-party outage",
    prior: 0.95,
    description: "Errors come from an external dependency (5xx, open circuit breaker). Nothing in the cluster fixes it: page.",
    diagnose(f) {
      const out = new Map<string, Hypothesis>();
      for (const [svc, text] of Object.entries(f.e.logs)) {
        const names = new Set<string>();
        for (const m of text.matchAll(/circuit breaker OPEN for ([\w.-]+)/gi)) names.add(m[1]!);
        for (const m of text.matchAll(/from [\w.-]+ \(([\w.-]+)\)/gi)) names.add(m[1]!);
        for (const name of names) {
          if (name in f.e.metrics || out.has(name)) continue;
          const h = hypothesis(this, name,
            `third-party provider outage: ${name} is returning errors upstream (external dependency; open circuit breaker in ${svc})`,
            null, "escalate",
            [
              /circuit breaker OPEN/i.test(text) && [0.4, `${svc}'s circuit breaker to ${name} is open`],
              /(5\d\d|timeout)[^\n]*from|from[^\n]*(5\d\d|timeout)/i.test(text) && [0.4, `${svc} gets 5xx/timeouts from ${name}`],
              f.sick(svc) && [0.2, `${svc} is failing because of it`],
            ],
            []);
          if (h) out.set(name, h);
        }
      }
      return [...out.values()];
    },
  },
  {
    id: "expired-cert",
    category: "expired TLS certificate",
    prior: 0.95,
    description: "TLS handshakes fail on an expired certificate. Rotation needs a human: page.",
    diagnose(f) {
      const out: Hypothesis[] = [];
      for (const [svc, text] of Object.entries(f.e.logs)) {
        if (!RE.cert.test(text)) continue;
        const cn = /CN=([\w-]+)/.exec(text)?.[1];
        const s = cn && cn in f.e.metrics ? cn : svc;
        const h = hypothesis(this, s, `expired TLS certificate (x509) on ${s}; it needs rotating`, null, "escalate",
          [[0.7, `TLS errors in ${svc}'s logs: certificate expired`], f.sick(s) && [0.2, `${s} is failing handshakes`], f.isRoot(s) && [0.1, `${s}'s dependencies are healthy`]],
          []);
        if (h && !out.some((o) => o.service === h.service)) out.push(h);
      }
      return out;
    },
  },
  {
    id: "transient-noise",
    category: "transient noise",
    prior: 0.9,
    description: "The alert fired on a brief spike that has already recovered. Fix: nothing; close it.",
    diagnose(f) {
      const s = f.e.alert.service;
      const anySick = Object.keys(f.e.sick).length > 0;
      const h = hypothesis(this, s,
        `transient noise on ${s}: a brief spike (e.g. a GC pause) that recovered on its own; no action needed`,
        null, "resolve",
        [
          !anySick && Object.keys(f.e.metrics).length > 0 && [0.5, "every service is within its thresholds now"],
          /back under|resolved|recovered/i.test(`${f.e.alert.status} ${f.e.alert.summary}`) && [0.25, "the alert's metric is back under its threshold"],
          RE.recovered.test(f.logs(s)) && [0.25, `${s}'s logs show it recovered`],
        ],
        [anySick && [1, `still unhealthy: ${Object.keys(f.e.sick).join(", ")}`]]);
      return h ? [h] : [];
    },
  },
];

/** When nothing matches: say what's wrong and where, and hand it over. */
export function unknownHypothesis(e: Evidence): Hypothesis {
  const s = e.roots[0] ?? e.alert.service;
  const why = e.sick[s]?.join(", ") ?? "no clear signal";
  return {
    runbook: "none", category: "unknown", service: s, cause: `unexplained problem on ${s} (${why}); no runbook matched`,
    action: null, disposition: "escalate", score: 0, for: e.sick[s] ?? [], against: [], source: "runbooks",
  };
}
