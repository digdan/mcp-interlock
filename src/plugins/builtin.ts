import type { InterlockPlugin } from "./types.js";

/** Plugins that ship with interlock, loaded by name (`plugins: [{ name: oncall-remediation }]`). */
export const BUILTIN_PLUGINS: Record<string, () => Promise<InterlockPlugin<unknown>>> = {
  "oncall-remediation": async () => (await import("./oncall/index.js")).default as InterlockPlugin<unknown>,
};
