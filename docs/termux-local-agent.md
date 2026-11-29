# BugHunterAI local Termux agent

This is the **free, local-only** automation path. It requires no extra account,
API key, paid host, relay, or inbound network port.

## What it does

The agent maintains a small task queue under
`~/.local/state/claude-bughunter/agent/`. Tasks are JSON records with a fixed
schema and one of three allowlisted actions:

- `health` — report local Python/platform/project availability.
- `status` — run the fixed, read-only `git status --short --branch` check.
- `self-test` — run only `tests/test_local_agent.py` with Python unittest.

It does not accept shell strings, arbitrary arguments, target URLs, or uploaded
scripts. It has no network client and does not listen on a port. The global
BugHunterAI emergency-stop marker blocks queued task execution. Task files and
results are stored with restrictive permissions; symlinked state paths are
rejected.

## Termux usage

From the repository root:

```bash
python scripts/bughunter-agent.py enqueue health
python scripts/bughunter-agent.py run-once
python scripts/bughunter-agent.py status
```

Queue a local project status check:

```bash
python scripts/bughunter-agent.py enqueue status
python scripts/bughunter-agent.py run-once
```

Run the local worker loop (stop with Ctrl-C):

```bash
python scripts/bughunter-agent.py run --interval 5
```

The worker only processes tasks already written to its local queue. It does not
receive instructions from ChatGPT or any remote service. This is intentional:
remote ChatGPT-to-Termux control would require a communication channel and
credentials or a user-mediated transport, which this no-login/no-API version
does not use. ChatGPT can still help author changes in the connected repository;
the local agent handles its own Termux-side allowlisted jobs.

## Security boundaries

- No arbitrary shell execution or user-supplied command dispatch.
- No remote listener, polling service, or outbound network traffic.
- No target scanning is initiated by the agent.
- The existing authorization vault and scope checks remain authoritative for
  any separately invoked BugHunterAI recon workflow.
- This local worker is not a substitute for the separately hardened behavioral
  testing sandbox.
