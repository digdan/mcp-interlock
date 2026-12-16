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

Out of scope: a malicious upstream server's behavior after it receives an allowed call; compromise of the host running the proxy; covert channels that don't pass through tool arguments.
