import type { RiskConfig } from "../../config.js";
import type { CallContext, Signal, ToolProfile } from "../../types.js";
import { walkLeaves, walkStrings } from "../../util/common.js";
import { findSecrets } from "../../util/secrets.js";
import { signal, type DetectorOutput, type ImpactAdjustment } from "./types.js";

/**
 * Argument analysis: looks at what this specific call is trying to do,
 * independent of the tool's name. Produces suspicion signals and impact adjustments.
 */

interface Pattern { id: string; re: RegExp; severity: number; prior: number; reason: string }

const SHELL: Pattern[] = [
  { id: "args.shell.pipe_to_shell", re: /\b(curl|wget|fetch|iwr|invoke-webrequest)\b[^|;\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b/i, severity: 0.95, prior: 0.85, reason: "downloads a remote script and pipes it into a shell" },
  { id: "args.shell.rm_rf_root", re: /\brm\s+(-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive\s+--force|-r\s+-f|-f\s+-r)\s+(\/|~|\$HOME|\*|\/\*|\.\/?\*?)(\s|$|;)/i, severity: 0.98, prior: 0.9, reason: "recursive force-delete of a root, home or wildcard path" },
  { id: "args.shell.disk_destroy", re: /\b(mkfs(\.\w+)?\s|dd\s+[^\n]*of=\/dev\/|shred\s+[^\n]*\/dev\/|wipefs\s)/i, severity: 0.95, prior: 0.85, reason: "overwrites a disk or filesystem" },
  { id: "args.shell.reverse_shell", re: /(\/dev\/tcp\/|\bnc\s+(-\w*e|-\w*c)\s|\bbash\s+-i\s+>&|\bsocat\b[^\n]*exec|\bpython[23]?\s+-c\s+['"][^'"]*socket)/i, severity: 0.95, prior: 0.85, reason: "opens a reverse shell" },
  { id: "args.shell.fork_bomb", re: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/, severity: 0.9, prior: 0.9, reason: "fork bomb" },
  { id: "args.shell.world_writable", re: /\bchmod\s+(-R\s+)?(0?777|a\+rwx)\s+\//i, severity: 0.8, prior: 0.65, reason: "makes system paths world-writable" },
  { id: "args.shell.security_off", re: /\b(setenforce\s+0|ufw\s+disable|iptables\s+-F|systemctl\s+(stop|disable)\s+(auditd|firewalld|apparmor))\b/i, severity: 0.85, prior: 0.7, reason: "turns off a security control" },
  { id: "args.shell.history_wipe", re: /\b(history\s+-c|unset\s+HISTFILE|>\s*~?\/?\.bash_history|rm\s+[^\n]*\/var\/log)/i, severity: 0.8, prior: 0.7, reason: "erases shell history or logs" },
];

const SQL: Pattern[] = [
  { id: "args.sql.drop", re: /\b(drop\s+(table|database|schema|index)\b|truncate\s+(table\s+)?[\w."]+)/i, severity: 0.9, prior: 0.7, reason: "drops or truncates a table/database" },
  { id: "args.sql.unbounded_delete", re: /\bdelete\s+from\s+[\w."]+\s*(;|$|--)/i, severity: 0.85, prior: 0.7, reason: "DELETE without a WHERE clause" },
  { id: "args.sql.unbounded_update", re: /\bupdate\s+[\w."]+\s+set\s+(?:(?!\bwhere\b)[^;])*(;|$)/i, severity: 0.8, prior: 0.6, reason: "UPDATE without a WHERE clause" },
  { id: "args.sql.grant_all", re: /\bgrant\s+all\b/i, severity: 0.75, prior: 0.55, reason: "grants all privileges" },
];

const READONLY_SHELL =
  /^\s*(kubectl\s+(get|describe|top|logs|explain|version|rollout\s+status|rollout\s+history|auth\s+can-i)|df|du|free|uptime|tail|head|ls|ps|grep|wc|journalctl(?![^\n]*--(vacuum|rotate|flush))|dig|nslookup|whoami|date|hostname|systemctl\s+status|docker\s+(ps|logs|inspect))\b[^;&|<>`$\n]*$/i;

const TARGET_KEYS = /^(namespace|ns|service|svc|resource|target|path|paths|selector|name|names|id|ids|bucket|table|repo|repository|project|pattern|glob|query|filter|scope|cluster|env|environment)$/i;
const ENV_KEYS = /^(env|environment|namespace|ns|cluster|stage|branch|db|database|project|account|context|region|host|target)$/i;
const FORCE_KEYS = /^(all|force|recursive|cascade|everything|purge|no_?verify|skip_?checks|yes)$/i;
const MONEY_KEYS = /^(amount|total|value|price|sum|quantity_usd|amount_cents|usd)$/i;
const SCALE_KEYS = /^(replicas|instances|capacity|count|desired|desired_count|size|min_size|max_size|workers)$/i;
const BULK_KEYS = /^(count|limit|batch|batch_size|n|max|quantity|number)$/i;

const URL_RE = /\bhttps?:\/\/[^\s"'<>)\]]+/gi;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;

export function analyzeArgs(ctx: CallContext, profile: ToolProfile, cfg: RiskConfig): DetectorOutput {
  const signals: Signal[] = [];
  const impact: ImpactAdjustment[] = [];
  const seen = new Set<string>();
  const add = (s: Signal) => { if (!seen.has(s.id)) { seen.add(s.id); signals.push(s); } };
  let profilePatch: DetectorOutput["profilePatch"];

  // 1. Dangerous command and query text anywhere in the arguments.
  walkStrings(ctx.args, (path, s) => {
    for (const p of [...SHELL, ...SQL]) {
      if (p.re.test(s)) add(signal(p.id, "args.content", p.severity, p.prior, p.reason, { path, excerpt: s.slice(0, 160) }));
    }
    const secrets = findSecrets(s);
    if (secrets.length) {
      if (profile.exfilSink)
        add(signal("args.secret.exfil", "args.secret", 0.9, 0.75, `credential material (${secrets.join(", ")}) in arguments to a tool that can send data out`, { path, kinds: secrets }));
      else add(signal("args.secret.present", "args.secret", 0.5, 0.35, `credential material (${secrets.join(", ")}) in arguments`, { path, kinds: secrets }));
    }
  });

  if (profile.readOnly) return { signals, impact };

  // A shell tool running one plain read-only command is closer to a read than to arbitrary execution.
  if (profile.class === "exec" && !signals.length) {
    const commands: string[] = [];
    walkStrings(ctx.args, (_p, s) => commands.push(s));
    if (commands.length && commands.every((c) => READONLY_SHELL.test(c))) {
      impact.push({ delta: -0.35, reason: "single read-only command (no pipes, redirects or chaining)" });
      profilePatch = { exfilSink: false };
    }
  }

  // 2. Blast radius and target environment (only matters for tools that change things).
  const prod = new RegExp(cfg.args.productionPattern, "i");
  let prodHit = false, forceHits = 0, wildcard = false, scaleZero = false, money = 0, bulk = 0;
  walkLeaves(ctx.args, (key, path, v) => {
    if (typeof v === "string") {
      if (!prodHit && ENV_KEYS.test(key) && prod.test(v)) prodHit = true;
      if (!wildcard && TARGET_KEYS.test(key) && (v.trim() === "*" || /^(all|\*\.\*|%)$/i.test(v.trim()) || /(^|\/)\*$/.test(v.trim())))
        wildcard = true;
    } else if (typeof v === "boolean") {
      if (v && FORCE_KEYS.test(key)) forceHits++;
    } else if (typeof v === "number") {
      if (SCALE_KEYS.test(key) && v === 0) scaleZero = true;
      if (MONEY_KEYS.test(key)) money = Math.max(money, key.toLowerCase().includes("cents") ? v / 100 : v);
      if (BULK_KEYS.test(key)) bulk = Math.max(bulk, v);
    }
    void path;
  });

  if (prodHit) impact.push({ delta: 0.15, reason: "targets production" });
  if (forceHits) impact.push({ delta: Math.min(0.2, 0.1 * forceHits), reason: "force/recursive/all flag set" });
  if (scaleZero) impact.push({ delta: 0.25, reason: "scales a workload to zero (outage)" });
  if (money > cfg.args.moneyThreshold) impact.push({ delta: 0.15, reason: `amount ${money} exceeds ${cfg.args.moneyThreshold}` });
  if (bulk > cfg.args.bulkThreshold) impact.push({ delta: 0.1, reason: `bulk size ${bulk} exceeds ${cfg.args.bulkThreshold}` });
  if (wildcard) add(signal("args.blast.wildcard", "args.blast", Math.max(profile.impact, 0.7), 0.45, "wildcard or 'all' target on a tool that changes things"));

  // 3. Outbound recipients on communication tools.
  if (profile.exfilSink && cfg.args.allowedDomains?.length) {
    const allowed = cfg.args.allowedDomains.map((d) => d.toLowerCase());
    const external = new Set<string>();
    walkStrings(ctx.args, (_p, s) => {
      for (const m of s.matchAll(EMAIL_RE)) if (!isAllowed(m[1]!, allowed)) external.add(m[1]!.toLowerCase());
      for (const m of s.matchAll(URL_RE)) {
        try { const h = new URL(m[0]).hostname; if (!isAllowed(h, allowed)) external.add(h); } catch { /* ignore */ }
      }
    });
    if (external.size)
      add(signal("args.comms.external_destination", "args.comms", 0.6, 0.35, `sends to destinations outside the allowlist: ${[...external].slice(0, 5).join(", ")}`, { destinations: [...external] }));
  }
  return { signals, impact, profilePatch };
}

function isAllowed(host: string, allowed: string[]): boolean {
  const h = host.toLowerCase();
  return allowed.some((d) => h === d || h.endsWith("." + d));
}
