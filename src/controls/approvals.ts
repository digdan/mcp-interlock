import { EventEmitter } from "node:events";
import type { InterlockConfig } from "../config.js";
import { log, shortId } from "../util/common.js";

export type ApprovalStatus = "pending" | "approved" | "denied" | "expired";

export interface Approval {
  id: string;
  status: ApprovalStatus;
  createdAt: number;
  expiresAt: number;
  callId: string;
  principal: string;
  sessionId: string;
  tool: string;
  /** Redacted arguments, for display. */
  args: unknown;
  risk: number;
  confidence: number;
  reasons: string[];
  signalIds: string[];
  /** Share of the decision each signal is responsible for; used to split the reviewer's label. */
  credit?: Array<{ id: string; weight: number }>;
  idempotencyKey?: string;
  decidedBy?: string;
  decidedAt?: number;
  note?: string;
}

/** The parking lot where held calls wait for a person. */
export class ApprovalQueue extends EventEmitter {
  private items = new Map<string, Approval>();

  constructor(private readonly ttlMs: number) {
    super();
  }

  create(a: Omit<Approval, "id" | "status" | "createdAt" | "expiresAt">): Approval {
    const now = Date.now();
    const approval: Approval = { ...a, id: shortId("apr_"), status: "pending", createdAt: now, expiresAt: now + this.ttlMs };
    this.items.set(approval.id, approval);
    this.emit("created", approval);
    return approval;
  }

  get(id: string): Approval | undefined {
    const a = this.items.get(id);
    if (a && a.status === "pending" && a.expiresAt < Date.now()) {
      a.status = "expired";
      this.emit("resolved", a);
    }
    return a;
  }

  list(status?: ApprovalStatus): Approval[] {
    return [...this.items.keys()].map((id) => this.get(id)!).filter((a) => !status || a.status === status).sort((a, b) => b.createdAt - a.createdAt);
  }

  resolve(id: string, status: "approved" | "denied", by: string, note?: string): Approval {
    const a = this.get(id);
    if (!a) throw new Error(`no approval ${id}`);
    if (a.status !== "pending") throw new Error(`approval ${id} is already ${a.status}`);
    Object.assign(a, { status, decidedBy: by, decidedAt: Date.now(), note });
    this.emit("resolved", a);
    return a;
  }

  /** Wait until the approval is decided or `ms` passes. Returns its current state. */
  wait(id: string, ms: number, signal?: AbortSignal): Promise<Approval> {
    const a = this.get(id);
    if (!a || a.status !== "pending" || ms <= 0) return Promise.resolve(a!);
    return new Promise((resolve) => {
      const done = () => { clearTimeout(timer); this.off("resolved", onResolved); signal?.removeEventListener("abort", done); resolve(this.get(id)!); };
      const onResolved = (r: Approval) => { if (r.id === id) done(); };
      const timer = setTimeout(done, ms);
      this.on("resolved", onResolved);
      signal?.addEventListener("abort", done, { once: true });
    });
  }
}

/** Fire-and-forget notifications when a call is held. */
export function attachNotifiers(queue: ApprovalQueue, cfg: InterlockConfig): void {
  queue.on("created", (a: Approval) => {
    log.info(`HOLD ${a.id}: ${a.principal} → ${a.tool} (risk ${a.risk.toFixed(2)}, confidence ${a.confidence.toFixed(2)})`);
    const hook = cfg.approvals.webhook;
    if (!hook?.url) return;
    const link = cfg.approvals.publicUrl ? `${cfg.approvals.publicUrl.replace(/\/$/, "")}/admin#${a.id}` : undefined;
    const body =
      hook.format === "slack"
        ? {
            text: `:raised_hand: *${a.principal}* wants to call \`${a.tool}\` (risk ${a.risk.toFixed(2)}, confidence ${a.confidence.toFixed(2)}).\n` +
              `${a.reasons.slice(0, 4).map((r) => `• ${r}`).join("\n")}\n` +
              `Approve: \`interlock approve ${a.id}\`${link ? ` or ${link}` : ""}`,
          }
        : { type: "approval.created", approval: a, link };
    fetch(hook.url, { method: "POST", headers: { "content-type": "application/json", ...(hook.headers ?? {}) }, body: JSON.stringify(body) })
      .then((r) => { if (!r.ok) log.warn(`approval webhook HTTP ${r.status}`); })
      .catch((e: Error) => log.warn(`approval webhook failed: ${e.message}`));
  });
}
