# BugHunterAI Android companion

The `android-app` directory contains the native Kotlin + Jetpack Compose application. The Python engine and local API run in Termux on the same Android device. The API binds only to loopback (127.0.0.1) and requires a bearer token.

## First pairing

1. From the repository root in Termux, run `python -m cbh.api`.
2. On first interactive startup, copy the generated token into BugHunterAI.
3. Tap **Connect / Refresh** once. The app saves the token using Android Keystore-backed encryption.
4. Later app launches load the saved token automatically and retry a temporarily unavailable API every 15 seconds while the app is open.

## Start Termux automatically after reboot

Install the free Termux:Boot companion from the same trusted distribution source as Termux and open it once. Then run this one-time command from the repository root:

```bash
bash scripts/install-termux-boot.sh
```

Termux:Boot starts the loopback API supervisor after device boot. The supervisor restarts the API if it exits. Open BugHunterAI after reboot to reconnect. Android battery management and force-stopping Termux can still stop background work; see [the detailed setup and limitations](termux-local-agent.md#automatic-startup-and-reconnection-one-time-setup).

## Current app capabilities

- Dashboard and public bounty-program discovery from supported public datasets.
- Program detail and cached scope information; public discovery does not authorize testing.
- Authorization-evidence capture, exact asset allowlisting, approved-target setup, and scope-checked recon controls.
- Local source assessment, candidate findings, offline synthetic/static verification, assessment history, and report drafts.
- Findings, evidence, and report artifact browsing; bounded backup and restore.
- Manual bounty income/expense ledger, engagement status, emergency stop, and settings.
- Automatic reconnection to the local API while the app is open.

The default approved-target workflow performs deterministic, scope-checked, read-only reconnaissance and surface mapping. Discovered endpoints and possible exposures are leads, not confirmed vulnerabilities. It does not automatically submit reports or claim bounty rewards.

## Deliberate safety and integration limits

Live AI hunting and behavioral validation remain disabled until a separately hardened sandbox is implemented and tested with explicit scope, synthetic data, controlled egress, resource limits, logging, and a reliable kill switch. Do not enable live testing by bypassing these controls.

The local Termux agent has a fixed allowlist and no remote listener. There is no direct ChatGPT-to-Termux remote control bridge in this no-API/no-login configuration. The Android app controls the local API; it does not make ChatGPT a remote shell.

## Build

GitHub Actions builds a debug APK when Android source or the Android workflow changes. The debug APK is written to `android-app/app/build/outputs/apk/debug/app-debug.apk`. The emulator smoke-test step is currently non-blocking if the hosted emulator fails to boot, so a successful APK build is not proof of a physical-device test.
