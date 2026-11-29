# BugHunter AI — Android companion

Native Kotlin + Jetpack Compose companion for the Python engine in Termux.

## Build an APK

Open this folder in Android Studio and build the app with the assembleDebug Gradle task, or use the GitHub Actions workflow named Android APK. The debug APK is written to app/build/outputs/apk/debug/app-debug.apk.

## Connect to Termux

From the repository root in Termux, start:

    python -m cbh.api

At first startup it creates a random API token under ~/.config/claude-bughunter/api-token and prints it once. Keep the Termux session running. Open BugHunter AI, paste the token, and tap Connect / Refresh.

The service binds only to 127.0.0.1:8765 and requires a bearer token. It exposes bounty opportunities, asynchronous public-program discovery, the income/expense ledger, workspace file names, scope preview, approved-target summaries, Telegram status, and engagement status.

In the app, use **Discover / refresh bounty programs** to refresh public opportunity data from supported platform datasets. Discovery does not scan target assets. Use the earnings panel to record received bounty payments and research expenses; ledger entries are manual records, not automatic payment verification.

## Run an approved engagement

1. Import the program's published scope and read its rules:
   
       python -m cbh.cli scope import h1:PROGRAM_HANDLE -o scopes/PROGRAM_HANDLE.md

2. In the Android app's authorization/target section, enter the program ID and URLs, paste the current published policy snapshot, provide the repository-relative scope file, list exact authorized assets and excluded assets, set an expiry, identify the reviewer, and explicitly confirm authorization. The app creates an authorization-evidence record and an approved-target configuration. Do not include assets unless the current program policy explicitly authorizes them.
3. Review the policy and scope carefully. Before live scope reconnaissance, the engine re-fetches the policy over HTTPS, checks the evidence expiry and integrity, and fails closed if the policy cannot be verified or has changed.
4. Tap **Start scope recon** for the approved target. Refresh to view status. Reports and run artifacts are stored under ~/.bughunter-engagements/ on the Termux device.

The Android app's default engagement runs deterministic, scope-checked recon, surface ranking, attack-surface mapping, and a report without Claude authentication or an AI subscription. It makes read-only requests to approved targets. Discovered endpoints and possible exposures are leads, not confirmed vulnerabilities; this mode does not perform AI-driven exploit validation or claim findings are confirmed. It does not automatically submit reports or claim bounty rewards.

Claude-powered live hunting and behavioral validation are currently disabled. They remain blocked until a separately hardened sandbox with controlled networking, resource limits, synthetic data, logging, and a kill switch is implemented and tested. Do not pass `--ai-hunt` for a live target; the engine will fail closed before sending target requests. The offline test command does not need Claude Code and never contacts a target:

    python -m cbh.cli engage targets/approved/example.json --mock

Configure Telegram in Termux with cbh telegram-setup. Run opportunity discovery separately with cbh autopilot.
