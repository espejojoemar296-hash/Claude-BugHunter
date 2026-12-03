# Authorization Evidence and Emergency Stop

BugHunterAI treats a match in `scope.md` as necessary but not sufficient permission to test.

## Required authorization record

Before a target can be approved for network reconnaissance:

1. Open the current program page and policy on the bounty platform.
2. Confirm the program is active and the exact asset is explicitly authorized for testing.
3. Capture the current policy text and record the official program and policy HTTPS URLs.
4. In the Android Workspace screen, enter the program identifier, URLs, policy snapshot, authorized assets, excluded assets, evidence expiry, and reviewer.
5. Confirm the authorization checkbox. This is an operator attestation; BugHunterAI does not infer permission from public asset lists.
6. Approve the target only after the API verifies the new evidence against the reviewed scope file.

The API stores the policy snapshot and a SHA-256 digest in the local `.bughunter-authorization/` vault. The evidence record is authenticated with a local integrity key; the audit log records creation and authorization checks. The vault is excluded from Git by `.gitignore`. Successful authorization checks fail closed if the audit log cannot be safely appended; evidence creation is also rejected and the new record removed if its creation event cannot be logged. A failed denial-log write never changes a denied decision into an allowed one.

Evidence is rejected if it is missing, malformed, expired, more than seven days old, has a changed scope file, has a missing or modified policy snapshot, if the live policy page has changed or cannot be fetched, or if the record integrity check fails. A new record must be created after reviewing a changed program policy. The operator must still review the official page and captured text; an unchanged page hash is not legal authorization or proof that a particular test is permitted. Live policy fetches are restricted to supported platform domains (HackerOne, Bugcrowd, Intigriti, and YesWeHack) to prevent the local API from becoming a general-purpose URL fetcher.

## Asset matching rules

- A bare host in the evidence list authorizes that exact host only.
- A wildcard such as `*.example.test` authorizes matching subdomains only.
- Regex and CIDR rules are supported only when explicitly entered.
- Explicit out-of-scope rules always win.
- Every discovered recon host is checked against both `scope.md` and the authorization evidence before DNS resolution or HTTP probing.
- The live engagement engine receives a narrowed scope derived from the authorization evidence.

Do not add an entire domain, wildcard, or CIDR unless the program policy explicitly authorizes that range. A public asset inventory or a third-party relationship is not proof of authorization.

## API operations

All endpoints require the local API bearer token.

- `POST /authorization/record` creates a policy evidence record from an explicit operator attestation.
- `POST /targets/approve` requires `target`, `scope_file`, and the repository-relative `authorization_file`.
- `GET /emergency/status` reports the global stop state.
- `POST /emergency/stop` activates the global stop.
- `POST /emergency/reset` clears it after an operator explicitly chooses to resume.

## CLI

Network recon requires the evidence file:

```bash
cbh recon app.example.test --scope-file scope.md \
  --authorization-file .bughunter-authorization/RECORD.json
```

Offline synthetic mock runs do not contact targets and do not require authorization evidence. They must never be confused with a live engagement.

## Global emergency stop

The Android Dashboard's **Emergency Stop — All Network Activity** writes a local stop marker shared by the API, CLI, and engine recon code. It blocks new public discovery and network recon requests; unreadable or malformed stop markers fail closed. An already in-flight network request may finish, but subsequent requests are blocked. Public program-metadata downloads check the stop marker immediately before each outbound request, so a discovery run cannot continue issuing requests to later sources after the stop is activated. Fresh local cache reads do not require network access. Use **Resume Network Activity** only after the operator has reviewed the reason for the stop.

The marker defaults to `~/.config/claude-bughunter/emergency-stop.json`. Set `CBH_EMERGENCY_STOP_FILE` to override it for isolated tests.

## Safety boundary

This evidence workflow is a technical control, not legal advice or a guarantee of immunity. Authorization depends on the current program terms and the exact asset and test type. Destructive tests, denial of service, credential harvesting, data exfiltration, persistence, and automatic report submission remain prohibited by the project safety policy.


## Behavioral verification boundary

The live AI hunt/validation mode is disabled until a separately hardened sandbox is implemented and verified. It must provide explicit asset scope, synthetic data, controlled egress, resource limits, logging, and a reliable kill switch. The current automatic verification path is local static analysis and synthetic reasoning only; it does not execute target code or replay target requests. Offline mock runs remain available.


## Automatic local verification

Every local assessment runs a bounded verification pass after scanning. It checks that finding paths and source lines still exist, re-runs Python AST source-to-sink analysis for AST candidates, and runs a synthetic detector fixture suite. This pass is offline: zero network requests and no target code execution. A result of STATICALLY_REPRODUCED means the detector reproduces the source pattern, not that the vulnerability is exploitable or confirmed. Non-Python and heuristic-only findings remain candidates for human review.


## Report export formats

The CLI report command supports Markdown, HTML, JSON, and optional PDF export:

- `cbh report finding.md --format markdown --out drafts/report.md`
- `cbh report finding.md --format html --out drafts/report.html`
- `cbh report finding.md --format json --out drafts/report.json`
- `cbh report finding.md --format pdf --out drafts/report.pdf`

PDF export requires the optional extra: `pip install -e ".[pdf]"`. Exported formats redact common bearer tokens, secret assignments, private-key blocks, AWS access-key IDs, and email addresses. HTML output escapes untrusted markup and disables external content. JSON explicitly marks the result as a draft. No format is submitted automatically; an operator must review it first.


Assessment history and interrupted-job recovery ignore symlinked state files and symlinked assessment directories; state records are read only from real child directories inside the workspace assessment folder.
