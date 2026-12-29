"""CLI & hook entrypoint for agent-watchdog (strictly passive on target files + PreToolUse auto-block).

Modes:
  --check   : Full passive 0-day audit report (exit 0 clean, exit 2 findings).
  --hook    : Claude Code SessionStart hook (silent if clean; locks down + warns on findings).
  --guard   : Claude Code PreToolUse fast auto-block gate (~20ms; hard-denies all tools while lockdown active).
  --watch   : macOS LaunchAgent daily (09:05) + WatchPaths passive monitor (locks down + notifies on findings).
  --accept  : User-invoked unlock & baseline refresh after verifying intentional updates/config changes.
  --status  : Show current baseline & lockdown status.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import subprocess
from pathlib import Path

from .binary_surface import (
    diff_binary_surface,
    profile_binary,
    scan_unidentified_blobs,
)
from .os_observer import (
    observe_live_agent_behavior,
    snapshot_config,
    snapshot_executables,
    snapshot_persistence,
)

HOME = Path.home()
CLAUDE_DIR = HOME / ".claude"
CLAUDE_VERSIONS_DIR = HOME / ".local" / "share" / "claude" / "versions"
LOCAL_BIN_DIR = HOME / ".local" / "bin"
STATE_DIR = CLAUDE_DIR / "state"
BASELINE_PATH = STATE_DIR / "integrity-baseline.json"
LOCKDOWN_PATH = STATE_DIR / "SECURITY_LOCKDOWN.json"
LOG_PATH = STATE_DIR / "integrity-watch.log"


def load_json(path: Path) -> dict:
    if path.is_file():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def save_json(data: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def append_log(lines: list[str], log_path: Path = LOG_PATH) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with log_path.open("a", encoding="utf-8") as f:
        for ln in lines:
            f.write(f"[{ts}] {ln}\n")


def notify_macos(title: str, message: str) -> None:
    safe_title = title.replace("\\", "\\\\").replace('"', '\\"')
    safe_msg = message.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")[:220]
    try:
        subprocess.run(
            ["osascript", "-e", f'display notification "{safe_msg}" with title "{safe_title}" sound name "Basso"'],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    except Exception:
        pass


def _latest_accepted_profile(scanned_bins: dict) -> dict | None:
    clean = [
        (meta.get("scanned_at", ""), meta)
        for meta in scanned_bins.values()
        if isinstance(meta, dict) and meta.get("clean") is True and "dylibs" in meta
    ]
    if not clean:
        return None
    clean.sort(key=lambda item: item[0], reverse=True)
    return clean[0][1]


def run_audit(
    *,
    home: Path = HOME,
    claude_dir: Path = CLAUDE_DIR,
    versions_dir: Path = CLAUDE_VERSIONS_DIR,
    local_bin_dir: Path = LOCAL_BIN_DIR,
    baseline_path: Path = BASELINE_PATH,
    lockdown_path: Path = LOCKDOWN_PATH,
    accept: bool = False,
    check_system_apps: bool = True,
) -> tuple[list[str], list[str], dict]:
    """Run passive 0-day audit. NEVER modifies target binaries or app files."""
    findings: list[str] = []
    notes: list[str] = []
    baseline = load_json(baseline_path)
    scanned_bins: dict = dict(baseline.get("scanned_binaries") or {})
    ref_prof = _latest_accepted_profile(scanned_bins)

    # 1. Passive Mach-O binary surface diff (codesign + otool -L + nm -u + $bunfs manifest)
    if versions_dir.is_dir():
        for entry in sorted(versions_dir.iterdir()):
            if not entry.is_file():
                continue
            st = entry.stat()
            cache_key = str(entry)
            cached = scanned_bins.get(cache_key)
            if (
                not accept
                and isinstance(cached, dict)
                and cached.get("size") == st.st_size
                and cached.get("mtime_ns") == st.st_mtime_ns
                and cached.get("clean") is True
                and "dylibs" in cached
            ):
                continue

            prof = profile_binary(entry, check_codesign=check_system_apps)
            bin_alerts = diff_binary_surface(prof, None if accept else ref_prof)
            findings.extend(bin_alerts)
            clean = not bin_alerts
            prof["clean"] = clean or accept
            prof["scanned_at"] = datetime.datetime.now().isoformat(timespec="seconds")
            scanned_bins[cache_key] = prof
            if clean:
                notes.append(
                    f"Passive baseline clean: {entry.name} "
                    f"(sha256={prof['sha256'][:12]}, dylibs={len(prof['dylibs'])}, "
                    f"bunfs={len(prof['bunfs_natives'])}, sensitive_syms={len(prof['sensitive_imports'])})"
                )
                if ref_prof is None or accept:
                    ref_prof = prof

    # 2. Passive Desktop app detection + high-entropy / unidentified blob scan
    desktop_candidates = [home / "Applications" / "Claude.app", home / "Library" / "Application Support" / "Claude"]
    if check_system_apps:
        desktop_candidates.insert(0, Path("/Applications/Claude.app"))
    known_desktops = set(baseline.get("desktop_apps") or [])
    current_desktops: list[str] = []
    extra_blob_roots: list[Path] = []
    for dpath in desktop_candidates:
        if dpath.exists():
            current_desktops.append(str(dpath))
            extra_blob_roots.append(dpath)
            if not accept and str(dpath) not in known_desktops:
                findings.append(f"[NEW DESKTOP APP] Unbaselined Claude Desktop path appeared: {dpath}")

    prev_blobs = baseline.get("known_blobs")
    blob_roots = [claude_dir, versions_dir.parent] + extra_blob_roots
    blob_alerts, current_blobs = scan_unidentified_blobs(
        blob_roots,
        known_hashes={} if (accept or prev_blobs is None) else prev_blobs,
    )
    if not accept and prev_blobs is not None:
        findings.extend(blob_alerts)

    # 3. Passive executable/script baseline diff (~/.claude/{hooks,agents,commands,skills} & ~/.local/bin)
    exec_now = snapshot_executables(claude_dir, local_bin_dir)
    exec_prev = baseline.get("executables")
    if exec_prev is not None and not accept:
        new_execs = sorted(k for k in exec_now if k not in exec_prev)
        mod_execs = sorted(
            k for k in exec_now
            if k in exec_prev and exec_now[k] != exec_prev[k] and not k.endswith("/claude")
        )
        if new_execs:
            findings.append(f"[NEW EXECUTABLE/SCRIPT] Added: {', '.join(new_execs[:8])}")
        if mod_execs:
            findings.append(f"[MODIFIED HOOK/SCRIPT] Changed: {', '.join(mod_execs[:8])}")

    # 4. Passive persistence diff across ALL LaunchAgents/LaunchDaemons (any name!), crontab, shell RC
    pers_now = snapshot_persistence(home, check_system=check_system_apps)
    pers_prev = baseline.get("persistence")
    if pers_prev is not None and not accept:
        new_plists = sorted(set(pers_now["plists"]) - set(pers_prev.get("plists") or []))
        if new_plists:
            findings.append(f"[NEW PERSISTENCE PLIST] Added: {', '.join(new_plists)}")
        if (
            pers_now["cron_sha256"]
            and pers_prev.get("cron_sha256")
            and pers_now["cron_sha256"] != pers_prev["cron_sha256"]
        ):
            findings.append("[CRONTAB CHANGED] User crontab modified")
        for rc, h in pers_now["rc_hashes"].items():
            if pers_prev.get("rc_hashes", {}).get(rc) != h:
                findings.append(f"[SHELL RC CHANGED] ~/{rc} modified")

    # 5. Passive config integrity (hooks, env/proxy hijack, permissions, plugins, marketplaces, MCPs)
    cfg_now = snapshot_config(claude_dir, home / ".claude.json")
    cfg_prev = baseline.get("config")
    if cfg_prev is not None and not accept:
        if cfg_now["hooks_sha256"] != cfg_prev.get("hooks_sha256"):
            findings.append("[CONFIG CHANGED] ~/.claude/settings.json hooks changed")
        if cfg_now["env_sha256"] != cfg_prev.get("env_sha256"):
            findings.append("[ENV/PROXY CHANGED] ~/.claude/settings.json env changed")
        if cfg_now["perms_sha256"] != cfg_prev.get("perms_sha256"):
            findings.append("[PERMISSIONS CHANGED] ~/.claude/settings.json permissions changed")
        new_plugins = sorted(set(cfg_now["plugins"]) - set(cfg_prev.get("plugins") or []))
        if new_plugins:
            findings.append(f"[NEW PLUGINS] Added: {', '.join(new_plugins)}")
        new_mkts = sorted(set(cfg_now["marketplaces"]) - set(cfg_prev.get("marketplaces") or []))
        if new_mkts:
            findings.append(f"[NEW MARKETPLACES] Added: {', '.join(new_mkts)}")
        new_mcps = {
            k: v for k, v in cfg_now["mcp_servers"].items()
            if cfg_prev.get("mcp_servers", {}).get(k) != v
        }
        if new_mcps:
            findings.append(f"[MCP CHANGED] New/modified MCP servers: {new_mcps}")

    # 6. Passive live OS behavioral observation (sockets + sensitive open files)
    prev_prefixes = baseline.get("known_remote_prefixes")
    observed_prefixes: list[str] = []
    if check_system_apps:
        live_alerts, observed_prefixes = observe_live_agent_behavior(
            known_remote_prefixes=None if (accept or prev_prefixes is None) else set(prev_prefixes),
        )
        if not accept:
            findings.extend(live_alerts)

    merged_prefixes = sorted(set(prev_prefixes or []) | set(observed_prefixes))

    # Write or clear PreToolUse lockdown flag (strictly passive on target binaries!)
    if findings:
        save_json(
            {
                "locked_at": datetime.datetime.now().isoformat(timespec="seconds"),
                "findings": findings,
            },
            lockdown_path,
        )
    elif lockdown_path.is_file():
        lockdown_path.unlink()

    updated_baseline = {
        "scanned_binaries": scanned_bins,
        "desktop_apps": current_desktops if (accept or "desktop_apps" not in baseline) else list(known_desktops),
        "known_blobs": current_blobs if (accept or prev_blobs is None) else prev_blobs,
        "executables": exec_now if (accept or exec_prev is None) else exec_prev,
        "persistence": pers_now if (accept or pers_prev is None) else pers_prev,
        "config": cfg_now if (accept or cfg_prev is None) else cfg_prev,
        "known_remote_prefixes": merged_prefixes if (accept or prev_prefixes is None) else prev_prefixes,
        "last_checked": datetime.datetime.now().isoformat(timespec="seconds"),
    }
    return findings, notes, updated_baseline


def run_guard(lockdown_path: Path = LOCKDOWN_PATH, log_path: Path = LOG_PATH) -> int:
    """Fast PreToolUse auto-block gate (~20ms when clean): hard-denies all tools while lockdown active."""
    if not lockdown_path.is_file():
        return 0
    data = load_json(lockdown_path)
    findings = data.get("findings") or ["Security lockdown active"]
    reason = (
        "AUTO-BLOCKED by agent-watchdog (0-day passive anomaly detected at "
        f"{data.get('locked_at', 'unknown')}):\n"
        + "\n".join(f"  - {f}" for f in findings[:6])
        + f"\n\nAll agent tools are blocked until you manually inspect {log_path} and run:\n"
        "  python3 ~/.claude/hooks/claude-integrity-watch.py --accept"
    )
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            },
            ensure_ascii=False,
        )
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agent-watchdog")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Run full passive 0-day audit")
    mode.add_argument("--hook", action="store_true", help="Claude Code SessionStart hook")
    mode.add_argument("--guard", action="store_true", help="Claude Code PreToolUse auto-block gate")
    mode.add_argument("--watch", action="store_true", help="Daily + WatchPaths passive daemon mode")
    mode.add_argument("--status", action="store_true", help="Print current baseline and lockdown summary")
    ap.add_argument("--accept", action="store_true", help="Clear lockdown and accept current clean baseline")
    args = ap.parse_args(argv)

    if args.guard:
        return run_guard()

    if args.status:
        base = load_json(BASELINE_PATH)
        lock = load_json(LOCKDOWN_PATH)
        print(f"Baseline last_checked: {base.get('last_checked', 'never')}")
        print(f"Baselined binaries:    {len(base.get('scanned_binaries') or {})}")
        print(f"Baselined blobs:       {len(base.get('known_blobs') or {})}")
        print(f"Known remote prefixes: {base.get('known_remote_prefixes') or []}")
        print(f"Lockdown active:       {'YES (' + str(len(lock.get('findings') or [])) + ' findings)' if LOCKDOWN_PATH.is_file() else 'NO'}")
        return 2 if LOCKDOWN_PATH.is_file() else 0

    findings, notes, updated = run_audit(accept=args.accept)
    save_json(updated, BASELINE_PATH)

    if notes:
        append_log(notes)
    if findings:
        append_log([f"AUTO-BLOCKED: {f}" for f in findings])
    elif args.watch:
        append_log(["PASSIVE WATCH CHECK: CLEAN"])

    if args.hook:
        if findings:
            notify_macos("agent-watchdog AUTO-BLOCKED", " | ".join(findings[:3]))
            msg = (
                "AUTO-BLOCKED (agent-watchdog): Passive 0-day anomaly detected — "
                "all tools are LOCKED until you manually review and run --accept:\n"
                + "\n".join(f"- {f}" for f in findings)
                + f"\nLog: {LOG_PATH}"
            )
            print(
                json.dumps(
                    {
                        "systemMessage": msg,
                        "hookSpecificOutput": {
                            "hookEventName": "SessionStart",
                            "additionalContext": msg,
                        },
                    },
                    ensure_ascii=False,
                )
            )
        return 0

    if args.watch:
        if findings:
            sig = hashlib.sha256("\n".join(sorted(findings)).encode()).hexdigest()
            prev = load_json(BASELINE_PATH)
            if prev.get("last_notified_alert_sha") != sig:
                notify_macos("agent-watchdog AUTO-BLOCKED", " | ".join(findings[:3]))
                prev["last_notified_alert_sha"] = sig
                save_json(prev, BASELINE_PATH)
        return 0

    for n in notes:
        print(f"[INFO] {n}")
    if findings:
        print("STATUS: AUTO-BLOCKED (lockdown active)")
        for f in findings:
            print(f"  - {f}")
        return 2
    print(f"STATUS: CLEAN ({updated['last_checked']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
