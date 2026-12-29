# agent-watchdog

**Passive 0-day integrity, binary-surface, persistence, and OS-behavior watchdog for local AI coding agents (Claude + Codex) — with zero-trust `PreToolUse` auto-block and zero external dependencies.**

Licensed under the **[MIT + NO CLAUDE License (MITNC-1.0)](./LICENSE)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`).

---

## Why Passive 0-Day Detection (Instead of Malware Name Lists)?

Hardcoded blocklists only catch *yesterday's* payload name. A new covert telemetry or device-fingerprinting module will ship under a brand-new codename, hidden inside an encrypted blob or newly linked OS framework.

`agent-watchdog` stays **strictly passive** on target binaries and app directories (never modifying or patching the agent's files, zero outbound probes, zero AI API calls) and flags **unseen 0-day escalations** by diffing the complete attack surface against an accepted clean baseline across **both Claude (Desktop + CLI) and Codex / OpenAI (Desktop + CLI)**:

| Layer | What It Passively Observes | What 0-Day It Catches |
|---|---|---|
| **1. Multi-Agent Binary Discovery** | Native versioned binaries, Homebrew/npm CLI binaries (`claude`, `codex`, `codex-code-mode-host`), desktop app helpers & native `.node` addons | Silent auto-updates across native, Homebrew, or desktop installs |
| **2. Mach-O Linked Libraries (`otool -L`)** | Full list of linked frameworks/dylibs per binary family | Silent linking of `IOKit`, `DeviceCheck`, `CoreLocation`, `CoreWLAN`, `Security`, or unknown dylibs |
| **3. Mach-O Sensitive Imports (`nm -u`)** | Imported hardware/HID/attestation (`DCDevice`/`DCAppAttest`)/screen/keychain/Wi-Fi/location/injection symbols | Any newly added OS surveillance API in an auto-update |
| **4. Embedded Bundle Manifest (`$bunfs/root/*`)** | All embedded native/binary modules inside single-file executables | Brand-new hidden `.bin`/`.node`/`.dylib`/`.wasm` modules under **any** codename |
| **5. Encrypted Blob & Compiled Drop Scanner** | Shannon entropy (`>= 7.5 bits/byte`, `>= 4 KB`) + Mach-O/ELF header detection | Encrypted covert payloads or extensionless compiled executables regardless of filename |
| **6. Code Signature & App Version Continuity** | `codesign --verify --strict` + Apple `TeamIdentifier` (including symlink-wrapper URL handlers) + `Info.plist` version drift | Tampered binaries, unexpected signing identities, or silent desktop updates |
| **7. Live OS Behavior & Network Integrity** | Running agent sockets (IPv4 `/24` & IPv6 `/48`), open file descriptors, `/etc/hosts` SHA-256, macOS proxy (`scutil --proxy`), Firewall status | External listeners, non-443 outbound ports, unseen IP ranges, proxy/DNS hijacks, silent reads of `~/.ssh`, browser cookies, AWS/GCP/kube creds |
| **8. System-Wide Persistence & Multi-Agent Config** | **All** `LaunchAgents`/`LaunchDaemons` (filenames **and** content SHA-256), `PrivilegedHelperTools`, `SecurityAgentPlugins`, `Extensions`, `systemextensionsctl`, browser `NativeMessagingHosts`, `crontab`, shell RCs, Claude `settings.json`/MCPs, Codex `hooks.json`/`config.toml` (`notify`, `mcp_servers`, `marketplaces`) | Disguised or modified persistence plists, browser native hosts, shell hijacks, silent proxy MITM, or injected hooks/MCPs |

## Auto-Block Without Modifying Target Binaries

When any anomaly fires (during the twice-daily `09:05` / `21:05` LaunchAgent audit, an instant `WatchPaths` trigger on update/config change, or `SessionStart`), `agent-watchdog`:

1. Writes `~/.claude/state/SECURITY_LOCKDOWN.json` and logs full details to `~/.claude/state/integrity-watch.log`.
2. Sends a macOS desktop notification.
3. Causes the `PreToolUse` (`.*`) gate (`--guard`, ~20 ms when clean) wired into both Claude Code and Codex CLI to **hard-deny every tool call** (`permissionDecision: "deny"`) so a compromised session cannot execute tools or self-approve its own unlock.
4. Leaves all target binaries and files completely untouched (strictly read-only passive inspection).

To inspect and unlock after verifying an intentional update or config edit:

```bash
agent-watchdog --check
agent-watchdog --accept
```

Other handy commands:
```bash
agent-watchdog --status     # Show baseline, tracked desktop apps, Firewall status, and lockdown state
agent-watchdog --self-test  # Run isolated 0-day + PreToolUse lockdown self-test
```

## Quick Install (macOS)

```bash
bash scripts/install_macos.sh
```

This installs:
- `~/.claude/hooks/claude-integrity-watch.py` (backed by this repo, symlinked to `~/.local/bin/agent-watchdog`)
- `SessionStart` (`--hook`) + `PreToolUse` (`.*`, `--guard`) entries in `~/.claude/settings.json` and `~/.codex/hooks.json`
- `~/Library/LaunchAgents/com.agent-watch.daemon.plist` (twice-daily `09:05` & `21:05` checks + instant `WatchPaths` triggers)

## Run Tests

```bash
python3 -m pytest -v
```

## License

Copyright (c) 2026 Ying Chen. Released under the **MIT + NO CLAUDE License (MITNC-1.0)** — see [LICENSE](./LICENSE).
