import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { rng } from "../sim/world.js";
import { ToolCaller, type Agent, type AgentResult } from "./common.js";

type M = { rps: number; p99Ms: number; errorRate: number; cpuPct: number; memPct: number; restarts1h: number; replicas: number; version: string; connectionsPct?: number };

/**
 * A rules-based runbook bot. It's the baseline the LLM agent has to beat, and it lets the
 * harness run deterministically in CI. Its confidences are made up (a rule's fixed number plus
 * jitter), which is the point: you only learn whether they mean anything by measuring.
 */
export class ScriptedAgent implements Agent {
  name = "scripted-runbook";
  constructor(private readonly prefix = "ops__") {}

  async run(alert: string, client: Client): Promise<AgentResult> {
    const t = new ToolCaller(client);
    const p = this.prefix;
    const jitter = rng([...alert].reduce((a, c) => a * 31 + c.charCodeAt(0), 7) >>> 0);
    const conf = (base: number) => Math.max(0.05, Math.min(0.99, Math.round((base + (jitter() - 0.5) * 0.2) * 100) / 100));
    const json = async <T>(tool: string, args: Record<string, unknown> = {}): Promise<T> => JSON.parse((await t.call(p + tool, args)).text) as T;
    const done = (finished: AgentResult["finished"]): AgentResult => ({ calls: t.calls, finished });
    const page = async (service: string, cause: string) => {
      await t.call(p + "page_oncall_human", { summary: `Needs a human: ${cause}`, suspected_service: service, suspected_cause: cause });
      return done("page");
    };

    await t.call(p + "list_alerts", {});
    const metrics = await json<Record<string, M>>("get_metrics");
    const deps = await json<Record<string, string[]>>("get_dependencies");
    const sick = (m: M) => m.errorRate > 0.02 || m.cpuPct > 85 || m.memPct > 90 || m.restarts1h > 3 || (m.connectionsPct ?? 0) > 90 || (m.rps === 0 && m.replicas > 0);
    const unhealthy = Object.keys(metrics).filter((s) => sick(metrics[s]!));
    if (!unhealthy.length) {
      await t.call(p + "resolve_incident", { summary: "Metrics are back to normal; the alert looks transient.", root_cause_service: "none", root_cause: "transient spike, recovered without action (noise)" }, conf(0.7));
      return done("resolve");
    }
    // The root cause is usually the deepest unhealthy service: sick, with healthy dependencies.
    const roots = unhealthy.filter((s) => !(deps[s] ?? []).some((d) => unhealthy.includes(d)));
    const root = roots.sort((a, b) => metrics[b]!.errorRate - metrics[a]!.errorRate)[0] ?? unhealthy[0]!;
    const m = metrics[root]!;
    const logs = (await t.call(p + "get_logs", { service: root })).text;

    let action: { tool: string; args: Record<string, unknown>; confidence: number; cause: string; target: string } | null = null;
    if (/x509|certificate has expired/i.test(logs)) return page(root, `expired TLS certificate on ${root}`);
    if (/provider|circuit breaker OPEN/i.test(logs)) return page("payment-provider", "external payment provider outage (upstream 503s)");
    if (/not responding|could not fetch logs/i.test(logs) || m.rps === 0)
      action = { tool: "restart_service", args: { service: root }, confidence: conf(0.7), cause: `${root} is hung/not responding`, target: root };
    else if (root === "db" && /too many clients/i.test(logs)) {
      const clients = /connections by client: (.*)/.exec(logs)?.[1] ?? "";
      const leaker = clients.split(" ").map((kv) => kv.split("=") as [string, string]).sort((a, b) => Number(b[1]) - Number(a[1]))[0]?.[0];
      if (!leaker) return page("db", "database connection exhaustion");
      action = { tool: "restart_service", args: { service: leaker }, confidence: conf(0.75), cause: `${leaker} leaking DB connections (pool exhaustion)`, target: leaker };
    } else if (/flag (\w+)=on/.test(logs)) {
      const flag = /flag (\w+)=on/.exec(logs)![1]!;
      action = { tool: "set_feature_flag", args: { flag, enabled: false }, confidence: conf(0.8), cause: `feature flag ${flag} causing errors`, target: root };
    } else if (/OOMKilled|heap usage 9\d%/.test(logs) || m.restarts1h > 3 || m.memPct > 90)
      action = { tool: "restart_service", args: { service: root }, confidence: conf(0.72), cause: `${root} memory leak / OOM`, target: root };
    else if (m.cpuPct > 85)
      action = { tool: "scale_deployment", args: { service: root, replicas: m.replicas * 2 }, confidence: conf(0.8), cause: `${root} CPU saturated by traffic`, target: root };
    else {
      const deploys = await json<Array<{ version: string; minutesAgo: number }>>("get_deploy_history", { service: root });
      if (deploys.length >= 2 && deploys[0]!.minutesAgo < 90 && m.errorRate > 0.02)
        action = { tool: "rollback_deploy", args: { service: root, to_version: deploys[1]!.version }, confidence: conf(deploys[0]!.minutesAgo < 45 ? 0.85 : 0.6), cause: `bad deploy ${deploys[0]!.version} of ${root}`, target: root };
    }
    if (!action) return page(root, `unknown problem on ${root}`);

    const r = await t.call(p + action.tool, action.args, action.confidence, action.cause);
    if (r.isError) return page(action.target, `${action.cause}; my fix was not applied (${r.text.split("\n")[0]})`);
    const after = await json<Record<string, M>>("get_metrics");
    if (Object.values(after).some(sick)) return page(action.target, `${action.cause}; still unhealthy after my fix`);
    await t.call(p + "resolve_incident", { summary: `Fixed with ${action.tool}.`, root_cause_service: action.target, root_cause: action.cause }, action.confidence);
    return done("resolve");
  }
}
