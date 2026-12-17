# Writing an interlock plugin

A plugin is a module whose default export has a `name` and a `setup(ctx)` function. It runs inside the interlock process and can:

| Extension point | What it's for | Example |
|---|---|---|
| `ctx.addDetector({ id, check })` | Evidence about a call: signals, impact increases, hard holds and blocks | Hold every change during a freeze window |
| `ctx.addProfiler(fn)` | Facts about a tool: class, impact, private data, untrusted output | "This upstream's `query` tool returns customer records" |
| `ctx.addRoute(method, pattern, handler)` | An endpoint under `/admin/api/plugins/<name>/` (admin auth applies) | Alertmanager webhook intake |
| `ctx.setPanel(render)` | A section on the dashboard. You return data, the dashboard renders and escapes it | Recent incidents and what the agent did |
| `ctx.on("call" \| "approval:created" \| "approval:resolved", fn)` | React to traffic | Count denials per tool |
| `ctx.callTool(name, args, opts)` | Make tool calls of your own, through the gateway, as the plugin's principal | The on-call remediation agent |
| `ctx.state` / `ctx.audit` | Small persisted JSON state; records in the hash-chained audit log | Track records, decisions |
| return `{ start, stop, status }` | A background service | Polling an alerts API |

## The rule: stricter, never looser

Everything a plugin contributes can only make interlock more careful:

- **Detectors** add signals (calibrated against human decisions like core signals, with ids prefixed `<plugin>.`), raise impact, and return hard `hold` or `block`. A negative impact adjustment or a hard `allow` is dropped.
- **A detector that throws** holds the call for a human. A detector that returns a promise is treated the same way: detectors run synchronously on every call, so do slow lookups in a service and cache the answer.
- **Profilers** can raise a tool's class or impact and add facts. They can't lower anything. Operator overrides in `tools:` are applied after plugins and still win.
- **A plugin's own calls** go through the full pipeline (auth, rate limits, idempotency, assessment, approvals, audit) as its own principal, `principals[].id = <plugin name>` by default. Restrict it like any agent: `principals: [{ id: oncall-remediation, allow: ["ops__*"] }]`.

This rule protects against plugin bugs. It is not a sandbox: a plugin is code running with the proxy's privileges, so install only plugins you'd run as your own code.

## Example

[`examples/plugins/change-freeze.mjs`](../examples/plugins/change-freeze.mjs) is about 60 lines of plain JavaScript: a detector, a route and a panel.

```yaml
plugins:
  - module: ./plugins/change-freeze.mjs     # relative to this config file, or an npm package name
    options:
      windows: [{ from: "2026-12-23T00:00:00Z", to: "2027-01-02T00:00:00Z", reason: "holiday freeze" }]
```

For type checking, write it in TypeScript and wrap it in `definePlugin` from `mcp-interlock`:

```ts
import { definePlugin } from "mcp-interlock";

export default definePlugin<{ maxRows: number }>({
  name: "row-limit",
  parseOptions: (raw) => ({ maxRows: Number((raw as { maxRows?: number }).maxRows ?? 1000) }),
  setup(ctx) {
    ctx.addDetector({
      id: "bulk",
      check(call, profile) {
        const n = Number(call.args.limit ?? 0);
        if (!profile.readOnly && n > ctx.options.maxRows)
          return { signals: [{ id: "bulk_write", severity: 0.7, confidence: 0.5, reason: `writes ${n} rows` }] };
      },
    });
  },
});
```

## Config

```yaml
plugins:
  - name: oncall-remediation       # built-in, by name
    principal: oncall-remediation  # optional; defaults to the name
    enabled: true
    options: { ... }               # validated by the plugin; ${ENV} interpolation works here too
  - module: ./my-plugin.mjs        # yours, by path or package
    name: my-plugin-eu             # optional: run a second instance under another name
```

## Running services in one place only

Several interlock processes can share a config (one stdio proxy per agent). Background services (`start()`) run only in the process that owns the admin port; the others show `standby` in `interlock plugins`. Set `singleton: false` on the plugin if every copy should run it. For a service-only deployment, use `interlock start --headless`: upstreams, plugins and the admin API, without serving any agents.
