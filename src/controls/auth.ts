import type { PrincipalConfig } from "../config.js";
import { globMatch, safeEqualHex, sha256 } from "../util/common.js";

export interface Principal {
  id: string;
  allow?: string[];
  deny?: string[];
}

/** Who is calling, and which tools they may see and call. */
export class Authenticator {
  private readonly entries: Array<{ principal: Principal; hashes: string[] }>;

  constructor(principals: PrincipalConfig[]) {
    this.entries = principals.map((p) => ({
      principal: { id: p.id, allow: p.allow, deny: p.deny },
      hashes: [
        ...(p.tokens ?? []).filter(Boolean).map((t) => sha256(t)),
        ...(p.tokenHashes ?? []).map((h) => h.replace(/^sha256:/, "").toLowerCase()),
      ],
    }));
  }

  get requiresTokens(): boolean {
    return this.entries.some((e) => e.hashes.length > 0);
  }

  /** Resolve an `Authorization: Bearer <token>` header. Constant-time comparison. */
  fromBearer(header: string | undefined): Principal | null {
    const m = /^Bearer\s+(.+)$/i.exec(header ?? "");
    if (!m) return null;
    const h = sha256(m[1]!.trim());
    let found: Principal | null = null;
    for (const e of this.entries) for (const candidate of e.hashes) if (safeEqualHex(candidate, h)) found = e.principal;
    return found;
  }

  byId(id: string): Principal | undefined {
    return this.entries.find((e) => e.principal.id === id)?.principal;
  }

  authorize(p: Principal, tool: string): { ok: true } | { ok: false; reason: string } {
    if (p.deny?.length && globMatch(p.deny, tool)) return { ok: false, reason: `principal ${p.id} is denied ${tool}` };
    if (p.allow?.length && !globMatch(p.allow, tool)) return { ok: false, reason: `principal ${p.id} is not allowed ${tool}` };
    return { ok: true };
  }
}
