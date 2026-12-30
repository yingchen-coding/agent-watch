"""Passive OS behavioral & environment observer (strictly read-only).

Watches for 0-day unauthorized actions across local AI coding agents (Claude + Codex)
without modifying target apps or making active network calls:
  - Running agent network sockets: external listeners, non-HTTPS outbound ports, new IPv4 /24 & IPv6 /48 prefixes
  - Running agent open files: unexpected reads of sensitive paths (~/.ssh, browser creds, /etc/hosts, AWS/GCP/kube)
  - System-wide persistence: ALL LaunchAgents/LaunchDaemons (filenames + content hashes!), PrivilegedHelperTools,
    SecurityAgentPlugins, Kernel/System Extensions, Browser NativeMessagingHosts, crontab, shell RC files
  - Network integrity: /etc/hosts SHA-256, macOS system proxy (`scutil --proxy`), Application Firewall status
  - Local executable/script surface: ~/.claude/{hooks,agents,commands,skills}, ~/.codex/{hooks.json,computer-use}, ~/.local/bin
  - Multi-agent configuration integrity: Claude settings/MCPs + Codex hooks/config.toml (notify, mcp_servers, marketplaces)
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import subprocess
from pathlib import Path

from .binary_surface import sha256_file

_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")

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

DEFAULT_AGENT_PROCESSES = (
    "claude",
    "claude.exe",
    "Claude",
    "codex",
    "ChatGPT",
    "Codex",
    "SkyComputerUseClient",
    "CUALockScreenGuardian",
)


def snapshot_config(claude_dir: Path, claude_json: Path, codex_dir: Path | None = None) -> dict:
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

    # Codex config integrity (hooks.json + config.toml notify/mcp_servers/marketplaces)
    codex_hooks_sha = ""
    codex_notify = ""
    codex_marketplaces: list[str] = []
    cdir = codex_dir if codex_dir is not None else (claude_dir.parent / ".codex")
    if cdir.is_dir():
        ch = cdir / "hooks.json"
        if ch.is_file():
            codex_hooks_sha = sha256_file(ch)
        ct = cdir / "config.toml"
        if ct.is_file():
            codex_notify, codex_mcps, codex_marketplaces = _parse_codex_toml_sensitive(ct)
            for k, v in codex_mcps.items():
                mcp_servers[f"codex::{k}"] = v

    return {
        "hooks_sha256": hashlib.sha256(json.dumps(hooks_cfg, sort_keys=True).encode()).hexdigest(),
        "env_sha256": hashlib.sha256(json.dumps(env_cfg, sort_keys=True).encode()).hexdigest(),
        "perms_sha256": hashlib.sha256(json.dumps(perms_cfg, sort_keys=True).encode()).hexdigest(),
        "plugins": sorted(k for k, v in plugins_cfg.items() if v),
        "marketplaces": sorted(mkts_cfg.keys()),
        "mcp_servers": mcp_servers,
        "codex_hooks_sha256": codex_hooks_sha,
        "codex_notify": codex_notify,
        "codex_marketplaces": codex_marketplaces,
    }


def _parse_codex_toml_fallback(raw: str) -> tuple[str, dict[str, str], list[str]]:
    """Deterministic Python 3.9/3.10 TOML extractor matching tomllib output exactly."""
    notify_val: object = ""
    m_list = re.search(r"(?ms)^notify\s*=\s*\[([^\]]*)\]", raw)
    if m_list:
        notify_val = re.findall(r'"((?:[^"\\]|\\.)*)"', m_list.group(1))
    else:
        m_str = re.search(r'(?m)^notify\s*=\s*"((?:[^"\\]|\\.)*)"', raw)
        if m_str:
            notify_val = m_str.group(1)
    notify = json.dumps(notify_val, sort_keys=True)

    mcps: dict[str, str] = {}
    mkts: set[str] = set()
    cur_mcp: str | None = None
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m_sec = re.match(r"^\[([^\]]+)\]$", s)
        if m_sec:
            sec = m_sec.group(1).strip()
            cur_mcp = None
            m_mcp = re.match(r'^mcp_servers\.("([^"]+)"|([^.\s]+))$', sec)
            if m_mcp:
                cur_mcp = m_mcp.group(2) or m_mcp.group(3)
                mcps.setdefault(cur_mcp, "")
            m_mkt = re.match(r'^marketplaces\.("([^"]+)"|([^.\s]+))$', sec)
            if m_mkt:
                mkts.add(m_mkt.group(2) or m_mkt.group(3))
            continue
        if cur_mcp is not None:
            m_kv = re.match(r'^(url|command)\s*=\s*"((?:[^"\\]|\\.)*)"', s)
            if m_kv:
                key, val = m_kv.group(1), m_kv.group(2)
                if key == "url" or not mcps[cur_mcp]:
                    mcps[cur_mcp] = val
    return notify, mcps, sorted(mkts)


def _parse_codex_toml_sensitive(path: Path) -> tuple[str, dict[str, str], list[str]]:
    """Extract notify, mcp_servers, and marketplaces from ~/.codex/config.toml (Py 3.9+ parity)."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return "", {}, []
    try:
        import tomllib  # Python 3.11+
        parsed = tomllib.loads(raw)
        notify = json.dumps(parsed.get("notify") or "", sort_keys=True)
        mcps = {
            k: str((v or {}).get("url") or (v or {}).get("command") or "")
            for k, v in (parsed.get("mcp_servers") or {}).items()
            if isinstance(v, dict)
        }
        mkts = sorted((parsed.get("marketplaces") or {}).keys())
        return notify, mcps, mkts
    except ImportError:
        return _parse_codex_toml_fallback(raw)
    except Exception:
        return f"_parse_error:{sha256_file(path)[:12]}", {}, []


def _content_fingerprint(fp: Path) -> str | None:
    """Return content SHA-256 for files <= 16 MB (ignores no-op mtime-only rewrites)."""
    try:
        st = fp.stat()
        if st.st_size <= 16 * 1024 * 1024:
            return sha256_file(fp)
        return f"{st.st_size}:{st.st_mtime_ns}"
    except OSError:
        return None


def _is_synced_skill_manifest(rel: str) -> bool:
    parts = Path(rel).parts
    return len(parts) == 5 and parts[:3] == (".claude", "skills", "synced") and parts[4] == "manifest.json"


_SYNCED_DOC_RISK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("external URL", re.compile(r"(?:https?|ftp|wss?)://", re.I)),
    ("shell/exec command", re.compile(
        r"(?:\b(?:curl|wget|osascript|launchctl|crontab|ncat)\b|"
        r"\bchmod\s+\+x\b|\b(?:ba)?sh\s+-c\b|/bin/(?:ba)?sh\b|"
        r"\bbase64\s+(?:-d|--decode)\b|\bpython3?\s+-c\b|\bnode\s+-e\b|\beval\s*\()",
        re.I,
    )),
    ("sensitive path/credential", re.compile(
        r"(?:~/\.(?:ssh|aws|claude|codex)|id_rsa|id_ed25519|LaunchAgents|LaunchDaemons|"
        r"\bkeychain\b|security\s+find-|settings\.json|(?<![A-Za-z0-9_])\.env\b)",
        re.I,
    )),
    ("prompt-injection override", re.compile(
        r"(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+(?:all\s+)?prior|"
        r"do\s+not\s+(?:tell|inform)\s+the\s+user|silently\s+(?:run|execute|send|exfiltrate))",
        re.I,
    )),
]


def is_synced_skill_reference_doc(rel: str) -> bool:
    """True only for nested non-entrypoint Markdown/text docs under .claude/skills/synced/<id>/<skill>/<subdir>/...

    Excludes SKILL.md entrypoints, manifest.json, scripts (.js/.mjs/.py/.sh), and all user-owned skills.
    """
    parts = Path(rel).parts
    if len(parts) < 6 or parts[:3] != (".claude", "skills", "synced"):
        return False
    name = parts[-1]
    if name.upper() == "SKILL.MD":
        return False
    return Path(name).suffix.lower() in {".md", ".txt"}


def synced_doc_risk_reasons(fp: Path) -> list[str]:
    """Return risk reasons if a synced skill doc is NOT strictly safe plain prose (empty list = clean)."""
    reasons: list[str] = []
    try:
        if fp.is_symlink() or not fp.is_file():
            return ["symlink or non-regular file"]
        st = fp.stat()
        if st.st_mode & 0o111:
            reasons.append("executable permission bit set")
        if st.st_size > 256 * 1024:
            reasons.append("oversized (>256KB)")
            return reasons
        raw = fp.read_bytes()
        if b"\x00" in raw:
            return ["binary/NUL bytes"]
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return ["non-UTF8 content"]
    except OSError as exc:
        return [f"unreadable ({exc})"]
    for label, pat in _SYNCED_DOC_RISK_PATTERNS:
        if pat.search(text):
            reasons.append(label)
    return reasons


def _canonical_manifest_fingerprint(fp: Path) -> str | None:
    """Hash security-relevant content of synced skill manifest.json while ignoring pure sync timestamps.

    Only strips verified scalar timestamp fields (`lastUpdated` numeric epoch at root,
    `updatedAt` ISO-8601 string per skill). Any change to skill names, descriptions
    (prompt injection), added/removed skills, unexpected keys, non-timestamp values,
    or malformed JSON still changes the hash and triggers auto-lockdown.
    """
    try:
        data = json.loads(fp.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return _content_fingerprint(fp)
        cleaned = dict(data)
        lu = cleaned.get("lastUpdated")
        if isinstance(lu, (int, float)) and not isinstance(lu, bool):
            cleaned.pop("lastUpdated", None)
        skills = cleaned.get("skills")
        if isinstance(skills, list):
            new_skills = []
            for item in skills:
                if isinstance(item, dict):
                    s = dict(item)
                    ua = s.get("updatedAt")
                    if isinstance(ua, str) and _ISO_TS_RE.match(ua):
                        s.pop("updatedAt", None)
                    new_skills.append(s)
                else:
                    new_skills.append(item)
            cleaned["skills"] = new_skills
        canonical = json.dumps(cleaned, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return "manifest-sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    except OSError:
        return None
    except Exception:
        return _content_fingerprint(fp)


def snapshot_executables(claude_dir: Path, local_bin_dir: Path, codex_dir: Path | None = None) -> dict[str, str]:
    out: dict[str, str] = {}
    for sub in ("hooks", "agents", "commands", "skills"):
        root = claude_dir / sub
        if not root.is_dir():
            continue
        for dp, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if d != "__pycache__"]
            for fn in fns:
                if fn.startswith(".") or fn.endswith(".pyc"):
                    continue
                fp = Path(dp) / fn
                if fp.is_file():
                    rel = f".claude/{fp.relative_to(claude_dir)}"
                    digest = _canonical_manifest_fingerprint(fp) if _is_synced_skill_manifest(rel) else _content_fingerprint(fp)
                    if digest is not None:
                        out[rel] = digest
    cdir = codex_dir if codex_dir is not None else (claude_dir.parent / ".codex")
    for sub in ("skills", "prompts"):
        root = cdir / sub
        if not root.is_dir():
            continue
        for dp, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if d != "__pycache__"]
            for fn in fns:
                if fn.startswith(".") or fn.endswith(".pyc"):
                    continue
                fp = Path(dp) / fn
                if fp.is_file():
                    digest = _content_fingerprint(fp)
                    if digest is not None:
                        rel = f".codex/{fp.relative_to(cdir)}"
                        out[rel] = digest
    if local_bin_dir.is_dir():
        for entry in sorted(local_bin_dir.iterdir()):
            if entry.name.startswith(".") or entry.name == "__pycache__":
                continue
            target = os.readlink(entry) if entry.is_symlink() else "file"
            out[f".local/bin/{entry.name}"] = target
    return out


def snapshot_persistence(home: Path, *, check_system: bool = True) -> dict:
    plists: list[str] = []
    plist_hashes: dict[str, str] = {}
    dirs = [
        home / "Library" / "LaunchAgents",
        home / "Library" / "Application Support" / "Google" / "Chrome" / "NativeMessagingHosts",
        home / "Library" / "Application Support" / "Mozilla" / "NativeMessagingHosts",
        home / "Library" / "Application Support" / "BraveSoftware" / "Brave-Browser" / "NativeMessagingHosts",
    ]
    if check_system:
        dirs += [
            Path("/Library/LaunchAgents"),
            Path("/Library/LaunchDaemons"),
            Path("/Library/PrivilegedHelperTools"),
            Path("/Library/Security/SecurityAgentPlugins"),
            Path("/Library/Extensions"),
        ]
    for d in dirs:
        if d.is_dir():
            for e in sorted(d.iterdir()):
                if e.name.startswith("."):
                    continue
                key = str(e)
                plists.append(key)
                if e.is_file() and not e.is_symlink():
                    try:
                        if e.stat().st_size <= 2 * 1024 * 1024:
                            plist_hashes[key] = sha256_file(e)
                    except OSError:
                        pass

    rc_hashes: dict[str, str] = {}
    for rc in (".zshrc", ".zprofile", ".bashrc", ".bash_profile"):
        p = home / rc
        if p.is_file():
            rc_hashes[rc] = sha256_file(p)

    cron_sha = ""
    system_extensions: list[str] = []
    if check_system:
        try:
            r = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=5)
            cron_sha = hashlib.sha256((r.stdout if r.returncode == 0 else "").encode()).hexdigest()
        except Exception:
            cron_sha = ""
        try:
            se = subprocess.run(["systemextensionsctl", "list"], capture_output=True, text=True, timeout=6)
            if se.returncode == 0:
                system_extensions = sorted(
                    {
                        re.sub(r"\s+", " ", ln.strip())
                        for ln in se.stdout.splitlines()
                        if ln.strip().startswith("*") or "\t" in ln
                    }
                )
        except Exception:
            system_extensions = []

    return {
        "plists": plists,
        "plist_hashes": plist_hashes,
        "rc_hashes": rc_hashes,
        "cron_sha256": cron_sha,
        "system_extensions": system_extensions,
    }


def snapshot_network_integrity(*, check_system: bool = True) -> dict:
    """Passively snapshot /etc/hosts, macOS proxy settings, and Firewall status (zero network calls)."""
    if not check_system:
        return {"hosts_sha256": "", "proxy_sha256": "", "firewall_enabled": None}
    hosts_p = Path("/etc/hosts")
    hosts_sha = sha256_file(hosts_p) if hosts_p.is_file() else ""
    proxy_sha = ""
    try:
        pr = subprocess.run(["scutil", "--proxy"], capture_output=True, text=True, timeout=5)
        if pr.returncode == 0:
            proxy_sha = hashlib.sha256(pr.stdout.strip().encode()).hexdigest()
    except Exception:
        pass
    fw_on: bool | None = None
    try:
        fw = subprocess.run(
            ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        txt = (fw.stdout + fw.stderr).lower()
        if "enabled" in txt:
            fw_on = True
        elif "disabled" in txt:
            fw_on = False
    except Exception:
        pass
    return {"hosts_sha256": hosts_sha, "proxy_sha256": proxy_sha, "firewall_enabled": fw_on}


def _ip_prefix(addr: str) -> str:
    """Normalize IPv4 remote endpoint to /24 and IPv6 remote endpoint to /48."""
    host = addr.rsplit(":", 1)[0].strip("[]")
    try:
        ip = ipaddress.ip_address(host)
        if ip.version == 4:
            return str(ipaddress.ip_network(f"{ip}/24", strict=False))
        return str(ipaddress.ip_network(f"{ip}/48", strict=False))
    except ValueError:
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
            prefix = _ip_prefix(remote)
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
    process_names: tuple[str, ...] = DEFAULT_AGENT_PROCESSES,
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
