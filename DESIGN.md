# Design notes

Decisions behind mcp-interlock, and the alternatives they were chosen over.

## The problem, stated precisely

An agent wants to make a tool call. The proxy must decide, in milliseconds and usually without a human, whether to let it through. It can be wrong in two directions: letting a harmful call through, or stopping a fine one. Stopping fine calls has a cost that rules-only gateways ignore: every unnecessary hold teaches reviewers to approve without reading, which makes the next real hold worthless. So the goal isn't "catch everything." It's to spend human attention only where it changes the outcome.

That needs two quantities per call, not one:

- **Risk:** what is at stake if this call is a mistake. Mostly a property of the tool and its arguments.
- **Confidence:** how likely it is that this call actually is a mistake. A property of the evidence.

A single "risk score" conflates them. Deleting a preview namespace is high-stakes and almost always fine; posting to a status channel is low-stakes and occasionally a credential leak. The right action differs, and only two axes can express that.

## Why noisy-OR across families

Signals are evidence. If two detectors that look at different things (argument content and provenance, say) both fire, the chance both are false alarms is roughly the product of their individual false-alarm rates. That is noisy-OR. Signals from the *same* detector are not independent (three shell patterns matching one command is one piece of evidence), so within a family only the strongest counts.

Each signal's contribution is also scaled by `severity / risk`. A signal that says "this might be a moderate problem" shouldn't make us confident about the worst case.

Rejected: a weighted sum (no probabilistic meaning, thresholds drift as detectors are added) and a learned classifier over all features (needs data no one has on day one, and can't explain its decisions in an audit record).

## Why calibration is per signal and per tool

Detector priors are guesses. Human decisions on held calls are the cheapest labeled data available, and they arrive for free. A Beta posterior per signal turns them into calibrated confidence with no training step, and it stays explainable: "this alarm has been right 3 times out of 11 on this tool."

Per-tool shrinkage matters because false alarms are tool-specific. The taint detector fires on legitimate ticket-guided rollbacks all day; it should quiet down for `rollback_deploy` without going quiet for `run_shell`. A hierarchical prior (global, then per tool) does this with two numbers.

Each label is split across a call's signals by their share of the confidence score, so a weak signal that happened to be present doesn't absorb a full label. Floors (`minConfidence`) keep critical detectors from being trained away by a run of approvals, whether from a careless reviewer or a deliberate one.

**What calibration can't do:** it only adjusts *signals*. A call held purely for its impact, with no signals, has nothing to calibrate. Those are fixed with rules (`action: allow` for routine destructive operations), and the roadmap's rule suggestions would propose them from approval history.

## Why provenance tracking lives in the proxy

The proxy is the only component that sees every tool result and every subsequent call, across every server the agent uses. That makes it the natural place to notice "text from a support ticket just showed up in a shell command." The mechanism is deliberately simple (verbatim substrings plus distinctive tokens: URLs, emails, backticked commands, paths) because it must be cheap and explainable. It misses paraphrase; `after_injection` and the lethal-trifecta check partly cover that at low confidence, and the judge can cover more.

## Why the model judge can only add evidence

An LLM judge reads the same untrusted content the agent read, so it can be injected too. If the judge could clear a call, an attacker would target the judge. So it can only contribute a `judge.flagged` signal, it's consulted only for calls already headed to a human, and its stated probability isn't used as confidence. Like every other detector, it earns confidence from human decisions.

## Holds that outlive the request

MCP clients time out long tool calls, and a human may take minutes. So a held call waits inline for `approvals.waitMs`, then returns a clear "HELD, not executed" result. The approval is stored under the call's idempotency key, so when the agent retries the identical call after approval it runs exactly once, and a third retry replays the result. A changed call is a new call and is assessed afresh, which is what you want: approval covers exactly what the human saw.

## Failure behavior

If assessment throws, the call doesn't run: the agent gets an error result and the audit log records the failure (fail closed). If an upstream call fails with an unknown outcome, the idempotency entry is cleared so a retry can proceed; exactly-once across a proxy crash needs idempotency support in the upstream server itself.

## Threat model, in brief

In scope: prompt injection via tool results, agents exceeding their mandate (destructive mistakes, loops, retries after a block), credential exfiltration through outbound tools, and tampering with the record of what happened.

Out of scope: a malicious upstream server's behavior after it receives an allowed call; compromise of the host running the proxy; covert channels that don't pass through tool arguments; a hostile plugin (plugins run in-process with the proxy's privileges).

## Why plugins can only tighten

A plugin is code the operator installs, so it can't be fully untrusted. But plugin bugs are likely, and a bug in a safety layer should fail toward a human, not toward "allowed". So the extension points are shaped so the worst a buggy plugin can do is cost reviewer time: detectors add evidence, raise impact and force holds or blocks; profilers raise risk; neither can lower anything or allow a call. A detector that throws holds the call. Operator config is still applied last, because it's the operator's explicit decision.

The same reasoning puts a plugin's own tool calls through the gateway. An agent that lives inside the proxy is still an agent: it gets a principal, allow/deny lists, rate limits, holds and audit records. The alternative, a trusted internal path, would make every plugin a bypass.

## The remediation agent's gate

The plugin asks the mirror image of interlock's question. Interlock asks *how bad if this call is a mistake* × *how sure are we that it is one*. The agent asks *how sure am I that I'm right* × *how bad if I'm not*. Both are two-axis decisions for the same reason: a single score conflates a cheap fix the agent is unsure of with an expensive fix it's sure of, and those need different handling.

Choices worth defending:

- **Runbooks over a free-form model.** A runbook's evidence and verdict are inspectable, and its accuracy can be measured per failure type. The model is an optional second opinion whose agreement raises confidence (noisy-OR, as for independent detectors) and whose disagreement blocks autonomous action. It never builds an action itself: it names a kind and a target, and the plugin fills in versions and replica counts from evidence or drops the suggestion.
- **Pooling by conclusion, then sharing.** Two runbooks that both say "roll back checkout" corroborate each other. Two that disagree split the evidence, so confidence drops even if one of them is strong. "Two plausible stories" is exactly when a human should pick.
- **Trust comes from verified outcomes.** Confidence is evidence × the runbook's track record, a Beta posterior over fixes that did or didn't make the metrics recover. A runbook starts at its prior and earns or loses autonomy. Human feedback on escalations counts too.
- **Absence of evidence isn't evidence of absence.** A read that fails lowers confidence, and runbooks may only use "there was no recent deploy" if the deploy history was actually read. A degraded-evidence test caught the alternative: with the deploy read failing, a CPU regression looked like a traffic spike and the plugin scaled it out alone.
- **Propose, don't just page.** When the diagnosis is plausible but not certain, the fix goes into interlock's approval queue with the diagnosis attached, so the reviewer's decision is one click and the call still runs exactly once. If nobody answers, the plugin pages.
- **Verify before claiming success.** A fix counts only if fresh metrics recover. A fix that didn't work is paged and counted against the runbook.
