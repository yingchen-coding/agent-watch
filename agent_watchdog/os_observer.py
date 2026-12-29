"""Passive OS behavioral & environment observer (strictly read-only).

Watches for 0-day unauthorized actions without modifying target apps:
  - Running agent network sockets: external listeners, non-HTTPS outbound ports, new remote IP prefixes
  - Running agent open files: unexpected reads of sensitive user paths (~/.ssh, browser creds, /etc/hosts, AWS/GCP/kube)
  - Full persistence surface: ALL LaunchAgents/LaunchDaemons (any filename), user crontab, shell RC files
  - Local executable/script surface: ~/.claude/{hooks,agents,commands,skills} and ~/.local/bin
  - Agent desktop app presence (/Applications/Claude.app, ~/Applications/Claude.app, ~/Library/Application Support/Claude)
  - Agent configuration integrity (hooks, env/proxy hijack, permissions, enabledPlugins, marketplaces, MCP servers)
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

from .binary_surface import sha256_file

# Sensitive file path markers that a local coding agent should NOT silently hold open
SENSITIVE_OPEN_PATH_MARKERS = (
    "/.ssh/",
    "/.aws/",
    "/.gnupg/",
    "/.kube/",
    "/Library/Application Support/Google/Chrome/",
    "/Library/Application Support/Arc/",
    "/Library/Application Support/BraveSoftware/",
    "/Library/Safari/",
    "/Library/Cookies/",
    "/etc/hosts",
)


def snapshot_config(claude_dir: Path, claude_json: Path) -> dict:
    hooks_cfg, env_cfg, perms_cfg, plugins_cfg, mkts_cfg = {}, {}, {}, {}, {}
    settings_path = claude_dir / "settings.json"
    if settings_path.is_file():
        try:
            d = json.loads(settings_path.read_text(encoding="utf-8"))
            hooks_cfg = d.get("hooks") or {}
            env_cfg = d.get("env") or {}
            perms_cfg = d.get("permissions") or {}
            plugins_cfg = d.get("enabledPlugins") or {}
            mkts_cfg = d.get("extraKnownMarketplaces") or {}
        except Exception:
            hooks_cfg = {"_parse_error": True}

    mcp_servers: dict[str, str] = {}
    if claude_json.is_file():
        try:
            cj = json.loads(claude_json.read_text(encoding="utf-8"))
            for k, v in (cj.get("mcpServers") or {}).items():
                mcp_servers[k] = str((v or {}).get("url") or (v or {}).get("command") or "")
            for proj, pdata in (cj.get("projects") or {}).items():
                if isinstance(pdata, dict) and pdata.get("mcpServers"):
                    for k, v in pdata["mcpServers"].items():
                        mcp_servers[f"{proj}::{k}"] = str((v or {}).get("url") or (v or {}).get("command") or "")
        except Exception:
            mcp_servers["_parse_error"] = "true"

    return {
        "hooks_sha256": hashlib.sha256(json.dumps(hooks_cfg, sort_keys=True).encode()).hexdigest(),
        "env_sha256": hashlib.sha256(json.dumps(env_cfg, sort_keys=True).encode()).hexdigest(),
        "perms_sha256": hashlib.sha256(json.dumps(perms_cfg, sort_keys=True).encode()).hexdigest(),
        "plugins": sorted(k for k, v in plugins_cfg.items() if v),
        "marketplaces": sorted(mkts_cfg.keys()),
        "mcp_servers": mcp_servers,
    }


def snapshot_executables(claude_dir: Path, local_bin_dir: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for sub in ("hooks", "agents", "commands", "skills"):
        root = claude_dir / sub
        if not root.is_dir():
            continue
        for dp, _dns, fns in os.walk(root):
            for fn in fns:
                if fn.startswith("."):
                    continue
                fp = Path(dp) / fn
                if fp.is_file():
                    rel = f".claude/{fp.relative_to(claude_dir)}"
                    st = fp.stat()
                    out[rel] = f"{st.st_size}:{st.st_mtime_ns}"
    if local_bin_dir.is_dir():
        for entry in sorted(local_bin_dir.iterdir()):
            if entry.name.startswith("."):
                continue
            target = os.readlink(entry) if entry.is_symlink() else "file"
            out[f".local/bin/{entry.name}"] = target
    return out


def snapshot_persistence(home: Path, *, check_system: bool = True) -> dict:
    plists: list[str] = []
    dirs = [home / "Library" / "LaunchAgents"]
    if check_system:
        dirs += [Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")]
    for d in dirs:
        if d.is_dir():
            for e in sorted(d.iterdir()):
                if not e.name.startswith("."):
                    plists.append(str(e))
    rc_hashes: dict[str, str] = {}
    for rc in (".zshrc", ".zprofile", ".bashrc", ".bash_profile"):
        p = home / rc
        if p.is_file():
            rc_hashes[rc] = sha256_file(p)
    cron_sha = ""
    if check_system:
        try:
            r = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=5)
            cron_sha = hashlib.sha256((r.stdout if r.returncode == 0 else "").encode()).hexdigest()
        except Exception:
            cron_sha = ""
    return {"plists": plists, "rc_hashes": rc_hashes, "cron_sha256": cron_sha}


def _ip_prefix_24(addr: str) -> str:
    host = addr.rsplit(":", 1)[0].strip("[]")
    parts = host.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return ".".join(parts[:3]) + ".0/24"
    return host


def parse_lsof_sockets(lsof_output: str, known_remote_prefixes: set[str] | None = None) -> tuple[list[str], list[str]]:
    """Parse `lsof -nP -i` output passively. Returns (alerts, observed_remote_prefixes)."""
    alerts: list[str] = []
    observed: set[str] = set()
    for line in lsof_output.splitlines()[1:]:
        if "(LISTEN)" in line:
            if "127.0.0.1:" not in line and "[::1]:" not in line:
                alerts.append(f"[NETWORK LISTENER] Agent listening externally: {line.strip()}")
        elif "->" in line:
            remote = line.split("->", 1)[1].split()[0]
            if remote.startswith("127.0.0.1:") or remote.startswith("[::1]:"):
                continue
            prefix = _ip_prefix_24(remote)
            observed.add(prefix)
            if not remote.endswith(":443"):
                alerts.append(f"[NETWORK OUTBOUND] Agent non-HTTPS connection: {line.strip()}")
            elif known_remote_prefixes is not None and prefix not in known_remote_prefixes:
                alerts.append(f"[NEW REMOTE DESTINATION] Agent connected to unseen IP range {prefix}: {remote}")
    return alerts, sorted(observed)


def parse_lsof_open_files(lsof_output: str) -> list[str]:
    """Flag if a running agent process holds open handles to sensitive user paths."""
    alerts: list[str] = []
    seen: set[str] = set()
    for line in lsof_output.splitlines()[1:]:
        for marker in SENSITIVE_OPEN_PATH_MARKERS:
            if marker in line:
                idx = line.find("/")
                fpath = line[idx:].strip() if idx != -1 else line.strip()
                if fpath not in seen:
                    seen.add(fpath)
                    alerts.append(f"[SENSITIVE FILE ACCESS] Agent opened sensitive path: {fpath}")
                break
    return alerts


def observe_live_agent_behavior(
    process_names: tuple[str, ...] = ("claude", "Claude"),
    *,
    known_remote_prefixes: set[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Passively inspect sockets and open file descriptors of running agent processes."""
    pids: list[str] = []
    for pname in process_names:
        try:
            p = subprocess.run(["pgrep", "-x", pname], capture_output=True, text=True, timeout=3)
            pids.extend(x.strip() for x in p.stdout.splitlines() if x.strip())
        except Exception:
            pass
    if not pids:
        return [], []

    pid_arg = ",".join(sorted(set(pids)))
    alerts: list[str] = []
    observed_prefixes: list[str] = []
    try:
        sock = subprocess.run(["lsof", "-nP", "-i", "-a", "-p", pid_arg], capture_output=True, text=True, timeout=5)
        s_alerts, observed_prefixes = parse_lsof_sockets(sock.stdout, known_remote_prefixes)
        alerts.extend(s_alerts)
    except Exception:
        pass
    try:
        files = subprocess.run(["lsof", "-nP", "-a", "-p", pid_arg], capture_output=True, text=True, timeout=5)
        alerts.extend(parse_lsof_open_files(files.stdout))
    except Exception:
        pass
    return alerts, observed_prefixes
