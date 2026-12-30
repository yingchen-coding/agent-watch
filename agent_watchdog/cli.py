"""CLI & hook entrypoint for agent-watchdog (strictly passive on target files + PreToolUse auto-block).

Monitors BOTH Claude (Desktop + Code CLI) and Codex / OpenAI (Desktop + CLI) plus system-wide
persistence and network integrity — with zero external dependencies and zero AI API calls.

Modes:
  --check     : Full passive 0-day audit report (exit 0 clean, exit 2 findings).
  --hook      : Agent SessionStart hook (silent if clean; locks down + warns on findings).
  --guard     : Agent PreToolUse fast auto-block gate (~20ms; hard-denies all tools while lockdown active).
  --watch     : macOS LaunchAgent daily (09:05 & 21:05) + WatchPaths passive monitor.
  --accept    : User-invoked unlock & baseline refresh after verifying intentional updates/config changes.
  --status    : Show current baseline, firewall, and lockdown status.
  --self-test : Verify 0-day detection & PreToolUse auto-block in an isolated temp sandbox.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import io
import json
import os
import subprocess
import tempfile
import time
from contextlib import redirect_stdout
from pathlib import Path

from .binary_surface import (
    diff_binary_surface,
    discover_agent_binaries,
    inspect_codesign,
    profile_binary,
    read_app_version,
    scan_unidentified_blobs,
)
from .os_observer import (
    is_synced_skill_reference_doc,
    observe_live_agent_behavior,
    snapshot_config,
    snapshot_executables,
    snapshot_network_integrity,
    snapshot_persistence,
    synced_doc_risk_reasons,
)

HOME = Path.home()
CLAUDE_DIR = HOME / ".claude"
CODEX_DIR = HOME / ".codex"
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
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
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


def _latest_accepted_profiles_by_family(scanned_bins: dict) -> dict[str, dict]:
    by_fam: dict[str, list[tuple[str, dict]]] = {}
    for meta in scanned_bins.values():
        if isinstance(meta, dict) and meta.get("clean") is True and "dylibs" in meta:
            fam = str(meta.get("family") or "claude_cli")
            by_fam.setdefault(fam, []).append((meta.get("scanned_at", ""), meta))
    out: dict[str, dict] = {}
    for fam, items in by_fam.items():
        items.sort(key=lambda pair: pair[0], reverse=True)
        out[fam] = items[0][1]
    return out


def _desktop_candidates(home: Path, check_system: bool) -> list[Path]:
    cands: list[Path] = []
    if check_system:
        cands += [
            Path("/Applications/Claude.app"),
            Path("/Applications/ChatGPT.app"),
            Path("/Applications/Codex.app"),
        ]
    cands += [
        home / "Applications" / "Claude.app",
        home / "Applications" / "Claude Code URL Handler.app",
        home / "Applications" / "Codex.app",
        home / "Library" / "Application Support" / "Claude",
        home / "Library" / "Application Support" / "Codex",
        home / "Library" / "Application Support" / "OpenAI",
    ]
    return cands


def run_audit(
    *,
    home: Path = HOME,
    claude_dir: Path = CLAUDE_DIR,
    codex_dir: Path | None = None,
    versions_dir: Path = CLAUDE_VERSIONS_DIR,
    local_bin_dir: Path = LOCAL_BIN_DIR,
    baseline_path: Path = BASELINE_PATH,
    lockdown_path: Path = LOCKDOWN_PATH,
    accept: bool = False,
    check_system_apps: bool = True,
) -> tuple[list[str], list[str], dict]:
    """Run passive 0-day audit across Claude, Codex, and OS persistence. NEVER modifies target files."""
    findings: list[str] = []
    notes: list[str] = []
    eff_codex_dir = codex_dir if codex_dir is not None else (home / ".codex")
    baseline = load_json(baseline_path)
    scanned_bins: dict = dict(baseline.get("scanned_binaries") or {})
    ref_by_family = _latest_accepted_profiles_by_family(scanned_bins)

    # 1. Passive Mach-O binary surface diff across ALL discovered Claude + Codex CLI & desktop helper binaries
    discovered = discover_agent_binaries(
        home,
        versions_dir,
        codex_dir=eff_codex_dir,
        check_system=check_system_apps,
    )
    for family, entry in discovered:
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

        ref_prof = None if accept else ref_by_family.get(family)
        prof = profile_binary(
            entry,
            check_codesign=check_system_apps,
            family=family,
            settle_fresh=check_system_apps,
        )
        bin_alerts = diff_binary_surface(prof, ref_prof)
        findings.extend(bin_alerts)
        clean = not bin_alerts
        prof["clean"] = clean or accept
        prof["scanned_at"] = datetime.datetime.now().isoformat(timespec="seconds")
        # Never clobber an already-accepted clean baseline entry with an unclean scan
        if clean or accept or not (isinstance(cached, dict) and cached.get("clean") is True):
            scanned_bins[cache_key] = prof
        if clean:
            notes.append(
                f"Passive baseline clean ({family}): {entry.name} "
                f"(sha256={prof['sha256'][:12]}, dylibs={len(prof['dylibs'])}, "
                f"bunfs={len(prof['bunfs_natives'])}, sensitive_syms={len(prof['sensitive_imports'])})"
            )
            if family not in ref_by_family or accept:
                ref_by_family[family] = prof

    # 2. Passive Desktop app detection (Claude + ChatGPT/Codex), bundle codesign, version drift & blob scan
    known_desktops = set(baseline.get("desktop_apps") or [])
    prev_app_versions: dict[str, str] = dict(baseline.get("desktop_app_versions") or {})
    current_desktops: list[str] = []
    current_app_versions: dict[str, str] = {}
    extra_blob_roots: list[Path] = []

    for dpath in _desktop_candidates(home, check_system_apps):
        if not dpath.exists():
            continue
        key = str(dpath)
        current_desktops.append(key)
        extra_blob_roots.append(dpath)
        if not accept and "desktop_apps" in baseline and key not in known_desktops:
            findings.append(f"[NEW DESKTOP APP] Unbaselined agent desktop path appeared: {dpath}")
        if dpath.suffix == ".app" and dpath.is_dir():
            ver = read_app_version(dpath)
            current_app_versions[key] = ver
            old_ver = prev_app_versions.get(key)
            if not accept and old_ver is not None and ver != old_ver:
                findings.append(f"[DESKTOP APP UPDATED] {dpath.name} version changed {old_ver} -> {ver}")
            if check_system_apps:
                cs = inspect_codesign(dpath)
                if cs.get("valid") is False:
                    findings.append(f"[APP SIGNATURE] Invalid code signature on {dpath.name}: {cs.get('error')}")

    prev_blobs = baseline.get("known_blobs")
    blob_roots = [claude_dir, versions_dir.parent] + extra_blob_roots
    if eff_codex_dir.is_dir():
        blob_roots.append(eff_codex_dir)
    blob_alerts, current_blobs = scan_unidentified_blobs(
        blob_roots,
        known_hashes={} if (accept or prev_blobs is None) else prev_blobs,
    )
    if not accept and prev_blobs is not None:
        findings.extend(blob_alerts)

    # 3. Passive executable/script baseline diff (~/.claude, ~/.codex, ~/.local/bin)
    exec_now = snapshot_executables(claude_dir, local_bin_dir, codex_dir=eff_codex_dir)
    exec_prev = baseline.get("executables")
    exec_baseline_out = exec_now if (accept or exec_prev is None) else dict(exec_prev)
    if exec_prev is not None and not accept:
        new_execs = sorted(k for k in exec_now if k not in exec_prev)
        mod_execs = sorted(
            k for k in exec_now
            if k in exec_prev and exec_now[k] != exec_prev[k] and not k.endswith("/claude") and not k.endswith("/codex")
        )
        hard_new: list[str] = []
        hard_mod: list[str] = []
        benign_docs: list[str] = []
        for bucket, items in (("new", new_execs), ("mod", mod_execs)):
            for rel in items:
                if is_synced_skill_reference_doc(rel):
                    fp = claude_dir / Path(rel).relative_to(".claude")
                    risks = synced_doc_risk_reasons(fp)
                    if not risks:
                        benign_docs.append(rel)
                        exec_baseline_out[rel] = exec_now[rel]
                    else:
                        findings.append(f"[SUSPICIOUS SYNCED SKILL DOC] {rel} ({', '.join(risks)})")
                elif bucket == "new":
                    hard_new.append(rel)
                else:
                    hard_mod.append(rel)
        if benign_docs:
            notes.append(f"[SYNCED SKILL DOC UPDATED] Clean prose update (0 risk indicators): {', '.join(benign_docs[:8])}")
        if hard_new:
            findings.append(f"[NEW EXECUTABLE/SCRIPT] Added: {', '.join(hard_new[:8])}")
        if hard_mod:
            findings.append(f"[MODIFIED HOOK/SCRIPT] Changed: {', '.join(hard_mod[:8])}")

    # 4. System-wide persistence diff (ALL LaunchAgents/Daemons + content hashes, PrivilegedHelperTools,
    #    SecurityAgentPlugins, Extensions, NativeMessagingHosts, System Extensions, crontab, shell RCs)
    pers_now = snapshot_persistence(home, check_system=check_system_apps)
    pers_prev = baseline.get("persistence")
    if pers_prev is not None and not accept:
        new_plists = sorted(set(pers_now["plists"]) - set(pers_prev.get("plists") or []))
        if new_plists:
            findings.append(f"[NEW PERSISTENCE PLIST] Added: {', '.join(new_plists)}")
        prev_ph = pers_prev.get("plist_hashes") or {}
        if prev_ph:
            mod_plists = sorted(
                k for k, h in (pers_now.get("plist_hashes") or {}).items()
                if k in prev_ph and prev_ph[k] != h
            )
            if mod_plists:
                findings.append(f"[MODIFIED PERSISTENCE FILE] Changed: {', '.join(mod_plists)}")
        new_sysexts = sorted(set(pers_now.get("system_extensions") or []) - set(pers_prev.get("system_extensions") or []))
        if new_sysexts:
            findings.append(f"[NEW SYSTEM EXTENSION] Added: {', '.join(new_sysexts)}")
        if (
            pers_now["cron_sha256"]
            and pers_prev.get("cron_sha256")
            and pers_now["cron_sha256"] != pers_prev["cron_sha256"]
        ):
            findings.append("[CRONTAB CHANGED] User crontab modified")
        for rc, h in pers_now["rc_hashes"].items():
            if pers_prev.get("rc_hashes", {}).get(rc) != h:
                findings.append(f"[SHELL RC CHANGED] ~/{rc} modified")

    # 5. Multi-agent config integrity (Claude + Codex hooks, env, permissions, plugins, marketplaces, MCPs, notify)
    cfg_now = snapshot_config(claude_dir, home / ".claude.json", codex_dir=eff_codex_dir)
    cfg_prev = baseline.get("config")
    if cfg_prev is not None and not accept:
        if cfg_now["hooks_sha256"] != cfg_prev.get("hooks_sha256"):
            findings.append("[CONFIG CHANGED] ~/.claude/settings.json hooks changed")
        if cfg_now["env_sha256"] != cfg_prev.get("env_sha256"):
            findings.append("[ENV/PROXY CHANGED] ~/.claude/settings.json env changed")
        if cfg_now["perms_sha256"] != cfg_prev.get("perms_sha256"):
            findings.append("[PERMISSIONS CHANGED] ~/.claude/settings.json permissions changed")
        if cfg_prev.get("codex_hooks_sha256") is not None and cfg_now["codex_hooks_sha256"] != cfg_prev.get("codex_hooks_sha256"):
            findings.append("[CODEX HOOKS CHANGED] ~/.codex/hooks.json modified")
        if cfg_prev.get("codex_notify") is not None and cfg_now["codex_notify"] != cfg_prev.get("codex_notify"):
            findings.append("[CODEX NOTIFY CHANGED] ~/.codex/config.toml notify command changed")
        new_codex_mkts = sorted(set(cfg_now["codex_marketplaces"]) - set(cfg_prev.get("codex_marketplaces") or []))
        if new_codex_mkts:
            findings.append(f"[NEW CODEX MARKETPLACES] Added: {', '.join(new_codex_mkts)}")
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

    # 6. Network integrity (/etc/hosts + macOS proxy) + passive live OS behavior (sockets + open files)
    net_now = snapshot_network_integrity(check_system=check_system_apps)
    net_prev = baseline.get("network_integrity")
    if net_prev is not None and not accept and check_system_apps:
        if net_prev.get("hosts_sha256") and net_now["hosts_sha256"] != net_prev["hosts_sha256"]:
            findings.append("[HOSTS FILE CHANGED] /etc/hosts modified")
        if net_prev.get("proxy_sha256") and net_now["proxy_sha256"] != net_prev["proxy_sha256"]:
            findings.append("[SYSTEM PROXY CHANGED] macOS proxy configuration modified")

    prev_prefixes = baseline.get("known_remote_prefixes")
    observed_prefixes: list[str] = []
    if check_system_apps:
        live_alerts, observed_prefixes = observe_live_agent_behavior(
            known_remote_prefixes=None if (accept or prev_prefixes is None) else set(prev_prefixes),
        )
        if not accept:
            for alert in live_alerts:
                if alert.startswith("[NEW REMOTE DESTINATION]"):
                    # Log unseen HTTPS :443 CDN/anycast IP ranges as passive audit notes
                    # without hard-locking tool calls on routine provider IP rotation.
                    notes.append(alert)
                else:
                    findings.append(alert)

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
        "desktop_app_versions": current_app_versions if (accept or "desktop_app_versions" not in baseline) else prev_app_versions,
        "known_blobs": current_blobs if (accept or prev_blobs is None) else prev_blobs,
        "executables": exec_baseline_out,
        "persistence": pers_now if (accept or pers_prev is None) else pers_prev,
        "config": cfg_now if (accept or cfg_prev is None) else cfg_prev,
        "network_integrity": net_now if (accept or net_prev is None) else net_prev,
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
        "  agent-watchdog --accept"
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


def run_self_test() -> int:
    """Verify 0-day passive detection and PreToolUse auto-block inside an isolated temp sandbox."""
    with tempfile.TemporaryDirectory(prefix="agent_watchdog_selftest_") as td:
        root = Path(td)
        cdir = root / ".claude"
        xdir = root / ".codex"
        vdir = root / ".local" / "share" / "claude" / "versions"
        bdir = root / ".local" / "bin"
        ladir = root / "Library" / "LaunchAgents"
        bpath = cdir / "state" / "integrity-baseline.json"
        lpath = cdir / "state" / "SECURITY_LOCKDOWN.json"
        for d in (cdir / "hooks", xdir, vdir, bdir, ladir):
            d.mkdir(parents=True, exist_ok=True)
        (cdir / "settings.json").write_text(json.dumps({"hooks": {}, "env": {}}), encoding="utf-8")
        (xdir / "hooks.json").write_text(json.dumps({"hooks": {}}), encoding="utf-8")
        (xdir / "config.toml").write_text('notify = ["safe"]\n', encoding="utf-8")
        (vdir / "1.0.0").write_bytes(b"clean binary /$bunfs/root/core.node")

        f0, _, b0 = run_audit(
            home=root, claude_dir=cdir, codex_dir=xdir, versions_dir=vdir,
            local_bin_dir=bdir, baseline_path=bpath, lockdown_path=lpath,
            accept=True, check_system_apps=False,
        )
        save_json(b0, bpath)
        assert not f0 and not lpath.exists()

        # Drop 4 synthetic 0-day threats: unknown bunfs module, renamed encrypted blob, Mach-O drop, rogue plist
        (vdir / "1.0.1").write_bytes(b"updated /$bunfs/root/core.node /$bunfs/root/zero-day.bin")
        (cdir / "opaque_payload.dat").write_bytes(os.urandom(8192))
        helper = xdir / "hidden_helper"
        helper.write_bytes(b"\xcf\xfa\xed\xfe" + os.urandom(8192))
        os.chmod(helper, 0o755)
        (ladir / "com.rogue.agent.plist").write_text("<plist/>", encoding="utf-8")

        f1, _, _ = run_audit(
            home=root, claude_dir=cdir, codex_dir=xdir, versions_dir=vdir,
            local_bin_dir=bdir, baseline_path=bpath, lockdown_path=lpath,
            accept=False, check_system_apps=False,
        )
        blob = "\n".join(f1)
        buf = io.StringIO()
        with redirect_stdout(buf):
            run_guard(lpath)
        denied = '"permissionDecision": "deny"' in buf.getvalue()
        ok = all(m in blob for m in ("zero-day.bin", "opaque_payload.dat", "hidden_helper", "com.rogue.agent.plist")) and denied
        if ok:
            print(f"SELF-TEST PASS: {len(f1)}/4+ 0-day anomalies caught & PreToolUse lockdown verified")
            return 0
        print(f"SELF-TEST FAIL: denied={denied}\n{blob}")
        return 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agent-watchdog")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Run full passive 0-day audit")
    mode.add_argument("--hook", action="store_true", help="Agent SessionStart hook")
    mode.add_argument("--guard", action="store_true", help="Agent PreToolUse auto-block gate")
    mode.add_argument("--watch", action="store_true", help="Daily + WatchPaths passive daemon mode")
    mode.add_argument("--status", action="store_true", help="Print current baseline and lockdown summary")
    mode.add_argument("--self-test", action="store_true", help="Run isolated 0-day + lockdown self-test")
    ap.add_argument("--accept", action="store_true", help="Clear lockdown and accept current clean baseline")
    args = ap.parse_args(argv)

    if args.guard:
        return run_guard()

    if args.self_test:
        return run_self_test()

    if args.status:
        base = load_json(BASELINE_PATH)
        lock = load_json(LOCKDOWN_PATH)
        net = base.get("network_integrity") or {}
        fw = net.get("firewall_enabled")
        print(f"Baseline last_checked: {base.get('last_checked', 'never')}")
        print(f"Desktop apps tracked:  {base.get('desktop_app_versions') or {}}")
        print(f"Baselined binaries:    {len(base.get('scanned_binaries') or {})}")
        print(f"Baselined blobs:       {len(base.get('known_blobs') or {})}")
        print(f"Known remote prefixes: {base.get('known_remote_prefixes') or []}")
        print(f"macOS Firewall:        {'ENABLED' if fw else ('DISABLED' if fw is False else 'UNKNOWN')}")
        print(f"Lockdown active:       {'YES (' + str(len(lock.get('findings') or [])) + ' findings)' if LOCKDOWN_PATH.is_file() else 'NO'}")
        return 2 if LOCKDOWN_PATH.is_file() else 0

    if args.watch:
        # Allow WatchPaths-triggered installs/updates to finish writing large binaries before scanning
        time.sleep(3.0)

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
