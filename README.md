# agent-watchdog

**Passive 0-day integrity, binary-surface, and OS-behavior watchdog for local AI coding agents — with zero-trust `PreToolUse` auto-block and zero external dependencies.**

Licensed under the **[MIT + NO CLAUDE License (MITNC-1.0)](./LICENSE)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`).

---

## Why Passive 0-Day Detection (Instead of Malware Name Lists)?

Hardcoded blocklists only catch *yesterday's* payload name. A new covert telemetry or device-fingerprinting module will ship under a brand-new codename, hidden inside an encrypted blob or newly linked OS framework.

`agent-watchdog` stays **strictly passive** on target binaries and app directories (never modifying or patching the agent's files) and flags **unseen 0-day escalations** by diffing the complete attack surface against an accepted clean baseline:

| Layer | What It Passively Observes | What 0-Day It Catches |
|---|---|---|
| **1. Mach-O Linked Libraries (`otool -L`)** | Full list of linked frameworks/dylibs | Silent linking of `IOKit`, `CoreLocation`, `CoreWLAN`, `Security`, or unknown dylibs |
| **2. Mach-O Sensitive Imports (`nm -u`)** | Imported hardware/HID/screen/keychain/Wi-Fi/location/injection symbols | Any newly added OS surveillance API in an auto-update |
| **3. Embedded Bundle Manifest (`$bunfs/root/*`)** | All embedded native/binary modules inside single-file executables | Brand-new hidden `.bin`/`.node`/`.dylib`/`.wasm` modules under **any** codename |
| **4. High-Entropy Encrypted Blob Scanner** | Shannon entropy (`>= 7.5 bits/byte`, `>= 4 KB`) on non-archive files | Encrypted covert payloads regardless of filename (`.bin`, `.dat`, `.pak`, extensionless) |
| **5. Code Signature Continuity** | `codesign --verify --strict` + Apple `TeamIdentifier` | Tampered binaries or unexpected signing identity |
| **6. Live OS Behavior (`lsof`)** | Running agent sockets + open file descriptors | External listeners, non-443 outbound ports, unseen remote IP ranges, silent reads of `~/.ssh`, browser cookies, AWS/GCP/kube creds, `/etc/hosts` |
| **7. Persistence & Config Integrity** | **All** `LaunchAgents`/`LaunchDaemons` (any filename), `crontab`, shell RC files, hooks, `env` proxy/base-URL overrides, permissions, plugins, marketplaces, MCP servers | Disguised persistence plists, shell hijacks, silent proxy MITM, or injected hooks/MCPs |

## Auto-Block Without Modifying Target Binaries

When any anomaly fires (either during the daily `09:05` LaunchAgent audit, an instant `WatchPaths` trigger on update/config change, or `SessionStart`), `agent-watchdog`:

1. Writes `~/.claude/state/SECURITY_LOCKDOWN.json` and logs full details to `~/.claude/state/integrity-watch.log`.
2. Sends a macOS desktop notification.
3. Causes the `PreToolUse` (`.*`) gate (`--guard`, ~20 ms when clean) to **hard-deny every tool call** (`permissionDecision: "deny"`) so a compromised session cannot execute tools or self-approve its own unlock.
4. Leaves all target binaries and files completely untouched (strictly read-only passive inspection).

To inspect and unlock after verifying an intentional update or config edit:

```bash
python3 ~/.claude/hooks/claude-integrity-watch.py --check
python3 ~/.claude/hooks/claude-integrity-watch.py --accept
```

## Quick Install (macOS)

```bash
bash scripts/install_macos.sh
```

This installs:
- `~/.claude/hooks/claude-integrity-watch.py` (thin launcher backed by this repo)
- `SessionStart` (`--hook`) + `PreToolUse` (`.*`, `--guard`) entries in `~/.claude/settings.json`
- `~/Library/LaunchAgents/com.agent-watch.daemon.plist` (daily `09:05` check + instant `WatchPaths` trigger)

## Run Tests

```bash
python3 -m pytest -v
```

## License

Copyright (c) 2026 Ying Chen. Released under the **MIT + NO CLAUDE License (MITNC-1.0)** — see [LICENSE](./LICENSE).
