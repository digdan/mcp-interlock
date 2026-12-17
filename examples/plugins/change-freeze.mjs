/**
 * Example plugin: hold every change during a change freeze.
 *
 *   plugins:
 *     - module: ./plugins/change-freeze.mjs
 *       options:
 *         windows:
 *           - { from: "2026-12-23T00:00:00Z", to: "2027-01-02T00:00:00Z", reason: "holiday freeze" }
 *         weekends: true          # also freeze Saturday and Sunday (UTC)
 *
 * It shows the three things most plugins need: a detector (which can hold or block, never allow),
 * an admin route, and a dashboard panel. Plain JavaScript, no build step: a plugin is any module
 * whose default export has a name and a setup function.
 */
export default {
  name: "change-freeze",
  version: "1.0.0",
  description: "Holds every write, deploy and delete during change-freeze windows.",

  parseOptions(raw) {
    const windows = (raw.windows ?? []).map((w, i) => {
      const from = Date.parse(w.from), to = Date.parse(w.to);
      if (!Number.isFinite(from) || !Number.isFinite(to) || to <= from) throw new Error(`windows[${i}] needs ISO "from" and "to", with to after from`);
      return { from, to, reason: String(w.reason ?? "change freeze") };
    });
    return { windows, weekends: raw.weekends === true };
  },

  setup(ctx) {
    const { windows, weekends } = ctx.options;
    const active = (now) => {
      const w = windows.find((x) => now >= x.from && now < x.to);
      if (w) return w.reason;
      const day = new Date(now).getUTCDay();
      return weekends && (day === 0 || day === 6) ? "weekend freeze" : null;
    };

    ctx.addDetector({
      id: "window",
      check(call, profile) {
        if (profile.readOnly) return;
        const reason = active(call.now);
        if (reason) return { hard: [{ id: "active", action: "hold", reason: `${reason}: changes need a human until it ends` }] };
      },
    });

    ctx.addRoute("GET", "status", () => ({ frozen: active(Date.now()), windows }));

    ctx.setPanel(() => {
      const reason = active(Date.now());
      return {
        title: "Change freeze",
        summary: reason ? `Frozen (${reason}): every change is held for a human.` : "No freeze in effect.",
        items: windows.filter((w) => w.to > Date.now()).map((w, i) => ({
          id: `window-${i}`, title: w.reason, status: Date.now() >= w.from ? "active" : "upcoming", tone: Date.now() >= w.from ? "warn" : "info",
          lines: [`${new Date(w.from).toISOString()} → ${new Date(w.to).toISOString()}`],
        })),
      };
    });
  },
};
