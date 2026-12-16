import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { canonicalJson, sha256 } from "../util/common.js";

export interface AuditRecord {
  seq: number;
  ts: string;
  type: string;
  prevHash: string;
  hash: string;
  [k: string]: unknown;
}

const GENESIS = "0".repeat(64);

/**
 * Append-only, hash-chained JSONL. Each record's hash covers its content and the previous hash,
 * so editing or deleting any line breaks the chain from that point on (`interlock audit verify`).
 */
export class AuditLog {
  private seq = 0;
  private prev = GENESIS;
  readonly memory: AuditRecord[] = [];

  constructor(private readonly path?: string, private readonly keepInMemory = 1000) {
    if (path) {
      mkdirSync(dirname(path), { recursive: true });
      if (existsSync(path)) {
        const lines = readFileSync(path, "utf8").trim().split("\n").filter(Boolean);
        const last = lines.at(-1);
        if (last) {
          const rec = JSON.parse(last) as AuditRecord;
          this.seq = rec.seq;
          this.prev = rec.hash;
        }
      }
    }
  }

  append(type: string, data: Record<string, unknown>): AuditRecord {
    const body = { seq: this.seq + 1, ts: new Date().toISOString(), type, ...data, prevHash: this.prev };
    const hash = sha256(this.prev + canonicalJson(body));
    const rec = { ...body, hash } as AuditRecord;
    if (this.path) appendFileSync(this.path, JSON.stringify(rec) + "\n");
    this.seq = rec.seq;
    this.prev = hash;
    this.memory.push(rec);
    if (this.memory.length > this.keepInMemory) this.memory.shift();
    return rec;
  }

  static verify(path: string): { ok: boolean; count: number; brokenAt?: number; error?: string } {
    const lines = readFileSync(path, "utf8").split("\n").filter(Boolean);
    let prev = GENESIS;
    let expectedSeq: number | null = null;
    for (let i = 0; i < lines.length; i++) {
      let rec: AuditRecord;
      try {
        rec = JSON.parse(lines[i]!) as AuditRecord;
      } catch {
        return { ok: false, count: i, brokenAt: i + 1, error: "unparseable line" };
      }
      const { hash, ...body } = rec;
      if (body.prevHash !== prev) return { ok: false, count: i, brokenAt: i + 1, error: "prevHash does not match previous record" };
      if (expectedSeq !== null && body.seq !== expectedSeq) return { ok: false, count: i, brokenAt: i + 1, error: "sequence gap" };
      if (sha256(prev + canonicalJson(body)) !== hash) return { ok: false, count: i, brokenAt: i + 1, error: "hash mismatch (record edited)" };
      prev = hash;
      expectedSeq = body.seq + 1;
    }
    return { ok: true, count: lines.length };
  }
}
