"""Passive 0-day binary surface analyzer (zero hardcoded malware names, strictly read-only).

Inspects local agent binaries, desktop app bundles, and resource directories without
modifying target files:
  1. Apple codesign strict verification + TeamIdentifier continuity (incl. symlink-wrapper apps).
  2. Mach-O linked shared libraries (`otool -L`) diff against accepted baseline.
  3. Mach-O imported privacy/hardware/input/attestation/network/security symbols (`nm -u`) diff.
  4. Embedded native/binary module manifest (`/$bunfs/root/*`) diff (codename-agnostic).
  5. High-entropy encrypted payload + unidentified compiled binary (Mach-O/ELF) detector.
"""
from __future__ import annotations

import hashlib
import math
import os
import plistlib
import re
import shutil
import subprocess
import time
from collections import Counter
from pathlib import Path

# Day-0 capability-oriented OS symbol prefixes (no malware names — detects NEW OS capabilities!)
SENSITIVE_SYMBOL_RE = re.compile(
    r"(?:^|_)(?:"
    r"IOHID|IOPlatform|IORegistry|IOService|IOKit|"
    r"SecItem|SecKeychain|SecTrust|SecCode|"
    r"DCDevice|DCAppAttest|DeviceCheck|"
    r"CGEventTap|CGDisplayCreateImage|SCStream|SCShareableContent|"
    r"AXUIElement|AXIsProcessTrusted|"
    r"AVCaptureDevice|CLLocationManager|"
    r"CWInterface|CNCopyCurrentNetworkInfo|"
    r"NSPasteboard|kTCCService|TCCAccess|"
    r"ptrace|task_for_pid|mach_vm_|sysctlbyname"
    r")[A-Za-z0-9_]*"
)

# Embedded native/binary payloads inside Bun single-file executables (codename-agnostic)
BUNFS_NATIVE_RE = re.compile(
    rb"/\$bunfs/root/[A-Za-z0-9_./-]+\.(?:bin|node|dylib|so|wasm|exe|dat|pak)"
)

# Extensions that are naturally compressed/media (excluded from high-entropy blob alarms)
KNOWN_COMPRESSED_EXTS = {
    ".gz", ".gzip", ".zip", ".zst", ".xz", ".bz2", ".tar", ".tgz",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".icns", ".pdf",
    ".mp3", ".mp4", ".wav", ".ogg", ".m4a", ".woff", ".woff2", ".ttf", ".otf",
    ".pyc", ".sqlite", ".db-wal", ".db-shm", ".sqlite-wal", ".sqlite-shm",
}

BINARY_EXTS = {".bin", ".dylib", ".so", ".node", ".wasm", ".dat", ".pak", ".enc", ".blob"}

COMPILED_MAGIC_PREFIXES = (
    b"\xcf\xfa\xed\xfe",  # Mach-O 64 LE
    b"\xfe\xed\xfa\xcf",  # Mach-O 64 BE
    b"\xce\xfa\xed\xfe",  # Mach-O 32 LE
    b"\xca\xfe\xba\xbe",  # Mach-O Universal
    b"\x7fELF",           # ELF
)

# Non-executable chat/log/history/browser-cache subdirectories pruned during walks
IGNORED_AGENT_SUBDIRS = {
    ".git",
    "file-history", "paste-cache", "debug", "projects", "backups",
    "sessions", "session-env", "telemetry", "downloads", "cache",
    "shell_snapshots", "generated_images", "sqlite", "log",
    "thread-writer-locks", "mcp-oauth-locks", "todos", "plans",
    "Cache", "Code Cache", "GPUCache", "DawnGraphiteCache", "DawnWebGPUCache",
    "IndexedDB", "Local Storage", "Session Storage", "WebStorage",
    "Crashpad", "Shared Dictionary", "blob_storage", "Partitions", "sentry",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def shannon_entropy(data: bytes) -> float:
    """Return Shannon entropy in bits/byte [0.0, 8.0]. Encrypted blobs typically exceed 7.5."""
    n = len(data)
    if n == 0:
        return 0.0
    counts = Counter(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def is_compiled_binary(path: Path) -> bool:
    """Return True if path begins with a Mach-O, ELF, or Windows PE executable header."""
    try:
        with path.open("rb") as f:
            head = f.read(4)
    except OSError:
        return False
    if any(head.startswith(m) for m in COMPILED_MAGIC_PREFIXES):
        return True
    if head[:2] == b"MZ" and path.suffix.lower() in {".exe", ".dll", ".bin"}:
        return True
    return False


def read_app_version(app_path: Path) -> str:
    """Read CFBundleShortVersionString (or CFBundleVersion) from a macOS .app bundle."""
    plist_path = app_path / "Contents" / "Info.plist"
    if not plist_path.is_file():
        return ""
    try:
        with plist_path.open("rb") as f:
            info = plistlib.load(f)
        return str(info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or "")
    except Exception:
        return ""


def resolve_codesign_target(path: Path) -> Path:
    """For symlink-wrapper .app bundles (e.g. URL handlers), resolve to the linked executable."""
    if path.is_dir() and path.suffix == ".app":
        macos_dir = path / "Contents" / "MacOS"
        if macos_dir.is_dir():
            entries = list(macos_dir.iterdir())
            if entries and all(e.is_symlink() for e in entries):
                return entries[0].resolve()
    return path


def _wait_file_stable(path: Path, *, max_wait_s: float = 6.0, poll_s: float = 1.0) -> None:
    """Wait briefly until a freshly written file's (size, mtime_ns) stops changing."""
    deadline = time.monotonic() + max_wait_s
    prev: tuple[int, int] | None = None
    while time.monotonic() < deadline:
        try:
            st = path.stat()
            cur = (st.st_size, st.st_mtime_ns)
        except OSError:
            return
        if prev is not None and cur == prev:
            return
        prev = cur
        time.sleep(poll_s)


def _run_codesign_once(target: Path) -> dict:
    v = subprocess.run(
        ["codesign", "--verify", "--strict", str(target)],
        capture_output=True,
        text=True,
        timeout=15,
    )
    valid = v.returncode == 0
    err = "" if valid else (v.stderr or v.stdout).strip()
    info = subprocess.run(
        ["codesign", "-dv", "--verbose=2", str(target)],
        capture_output=True,
        text=True,
        timeout=10,
    )
    blob = (info.stderr or "") + (info.stdout or "")
    m_team = re.search(r"TeamIdentifier=(\S+)", blob)
    m_id = re.search(r"Identifier=(\S+)", blob)
    return {
        "valid": valid,
        "error": err,
        "team_id": m_team.group(1) if m_team else "UNKNOWN",
        "identifier": m_id.group(1) if m_id else "UNKNOWN",
    }


def inspect_codesign(path: Path) -> dict:
    """Passively verify Apple code signature and extract TeamIdentifier."""
    target = resolve_codesign_target(path)
    try:
        res = _run_codesign_once(target)
        if not res["valid"] and target.is_file():
            try:
                age_s = time.time() - target.stat().st_mtime
            except OSError:
                age_s = 999.0
            if age_s < 10.0:
                # Re-verify once after a freshly written binary settles (prevents mid-write races)
                _wait_file_stable(target)
                res = _run_codesign_once(target)
        return res
    except FileNotFoundError:
        return {"valid": True, "error": "", "team_id": "UNAVAILABLE", "identifier": "UNAVAILABLE"}
    except Exception as exc:
        return {"valid": False, "error": str(exc), "team_id": "ERROR", "identifier": "ERROR"}


def inspect_macho_dylibs(path: Path) -> list[str]:
    """Return sorted list of shared libraries linked by a Mach-O binary (`otool -L`)."""
    try:
        r = subprocess.run(["otool", "-L", str(path)], capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            return []
        libs: list[str] = []
        for line in r.stdout.splitlines()[1:]:
            s = line.strip()
            if not s:
                continue
            libs.append(s.split(" (", 1)[0].strip())
        return sorted(set(libs))
    except FileNotFoundError:
        return []
    except Exception:
        return []


def inspect_sensitive_imports(path: Path) -> list[str]:
    """Return sorted list of security/privacy-relevant imported symbols (`nm -u`)."""
    try:
        r = subprocess.run(["nm", "-u", str(path)], capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            return []
        found: set[str] = set()
        for line in r.stdout.splitlines():
            sym = line.strip().split()[-1] if line.strip() else ""
            if sym and SENSITIVE_SYMBOL_RE.search(sym):
                found.add(sym)
        return sorted(found)
    except FileNotFoundError:
        return []
    except Exception:
        return []


def inspect_embedded_bunfs(path: Path) -> list[str]:
    """Return sorted list of embedded native/binary modules inside a Bun single-file executable."""
    found: set[str] = set()
    overlap = b""
    with path.open("rb") as f:
        while True:
            chunk = f.read(8 * 1024 * 1024)
            if not chunk:
                break
            window = overlap + chunk
            for m in BUNFS_NATIVE_RE.findall(window):
                found.add(m.decode("utf-8", errors="replace"))
            overlap = chunk[-256:]
    return sorted(found)


def discover_agent_binaries(
    home: Path,
    versions_dir: Path,
    *,
    codex_dir: Path | None = None,
    check_system: bool = True,
) -> list[tuple[str, Path]]:
    """Discover installed local AI coding agent binaries across native, Homebrew/npm, and desktop helpers.

    Returns a deduplicated list of `(family, binary_path)` pairs where `family` groups
    version-to-version diffs cleanly (so Claude and Codex baselines never collide).
    """
    found: list[tuple[str, Path]] = []
    seen: set[Path] = set()

    def _add(family: str, p: Path) -> None:
        try:
            rp = p.resolve()
        except OSError:
            return
        if rp.is_file() and rp not in seen:
            seen.add(rp)
            found.append((family, rp))

    # 1. Versioned single-file agent binaries (~/.local/share/claude/versions/*)
    if versions_dir.is_dir():
        for entry in sorted(versions_dir.iterdir()):
            if entry.is_file():
                _add("claude_cli", entry)

    # 2. Homebrew / npm / PATH installed CLI binaries (Claude Code + Codex CLI)
    if check_system:
        for cmd, family in (("claude", "claude_cli"), ("codex", "codex_cli")):
            which_p = shutil.which(cmd)
            if which_p:
                resolved = Path(which_p).resolve()
                if is_compiled_binary(resolved):
                    _add(family, resolved)

        for cand in (
            Path("/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"),
            Path("/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"),
        ):
            if cand.is_file():
                _add("claude_cli", cand)

        for codex_pkg in (
            Path("/opt/homebrew/lib/node_modules/@openai/codex"),
            Path("/usr/local/lib/node_modules/@openai/codex"),
        ):
            if codex_pkg.is_dir():
                for bin_name in ("codex", "codex-code-mode-host"):
                    for match in codex_pkg.glob(f"node_modules/@openai/*/vendor/*/bin/{bin_name}"):
                        if match.is_file():
                            _add(f"codex_cli:{bin_name}", match)

    # 3. Codex plugin appserver & computer-use binaries inside ~/.codex
    cdir = codex_dir if codex_dir is not None else (home / ".codex")
    if cdir.is_dir():
        appserver_bin = cdir / "plugins" / ".plugin-appserver" / "codex"
        if appserver_bin.is_file():
            _add("codex_appserver", appserver_bin)

    # 4. Desktop app native helper binaries (Claude.app & ChatGPT.app/Codex.app)
    desktop_helper_specs: list[tuple[str, Path]] = []
    if check_system:
        desktop_helper_specs += [
            ("claude_desktop", Path("/Applications/Claude.app")),
            ("codex_desktop", Path("/Applications/ChatGPT.app")),
            ("codex_desktop", Path("/Applications/Codex.app")),
        ]
    desktop_helper_specs += [
        ("claude_desktop", home / "Applications" / "Claude.app"),
        ("codex_desktop", home / "Applications" / "Codex.app"),
    ]
    for fam, app in desktop_helper_specs:
        if not app.is_dir():
            continue
        for sub in ("Contents/Helpers", "Contents/Resources/native"):
            sub_dir = app / sub
            if not sub_dir.is_dir():
                continue
            for item in sorted(sub_dir.iterdir()):
                if item.is_file() and not item.is_symlink() and is_compiled_binary(item):
                    _add(f"{fam}:{item.name}", item)

    return found


def profile_binary(
    path: Path,
    *,
    check_codesign: bool = True,
    family: str = "agent",
    settle_fresh: bool = False,
) -> dict:
    """Build a complete passive surface fingerprint for a binary file (strictly read-only)."""
    st = path.stat()
    if settle_fresh and (time.time() - st.st_mtime) < 5.0:
        _wait_file_stable(path)
        st = path.stat()
    return {
        "family": family,
        "path": str(path),
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "sha256": sha256_file(path),
        "codesign": inspect_codesign(path) if check_codesign else {"valid": True, "team_id": "SKIPPED", "error": ""},
        "dylibs": inspect_macho_dylibs(path),
        "sensitive_imports": inspect_sensitive_imports(path),
        "bunfs_natives": inspect_embedded_bunfs(path),
    }


def diff_binary_surface(new_prof: dict, ref_prof: dict | None) -> list[str]:
    """Compare a binary surface profile against an accepted reference profile.

    Flags 0-day surface escalations without relying on any hardcoded malware name:
      - Invalid code signature or changed Apple TeamIdentifier
      - Any newly linked Mach-O framework/dylib
      - Any newly imported privacy/hardware/input/attestation/security OS symbol
      - Any newly embedded `$bunfs/root/*` native/binary payload
    """
    alerts: list[str] = []
    name = Path(new_prof["path"]).name
    cs = new_prof.get("codesign") or {}
    if cs.get("valid") is False:
        alerts.append(f"[BINARY SIGNATURE] Invalid code signature on {name}: {cs.get('error')}")

    if ref_prof is None:
        return alerts

    ref_cs = ref_prof.get("codesign") or {}
    if (
        ref_cs.get("team_id") not in (None, "", "SKIPPED", "UNAVAILABLE")
        and cs.get("team_id") != ref_cs.get("team_id")
    ):
        alerts.append(
            f"[TEAM ID CHANGED] {name} TeamIdentifier changed "
            f"{ref_cs.get('team_id')} -> {cs.get('team_id')}"
        )

    new_dylibs = sorted(set(new_prof.get("dylibs") or []) - set(ref_prof.get("dylibs") or []))
    if new_dylibs:
        alerts.append(f"[NEW LINKED DYLIBS] {name} added linked libraries: {', '.join(new_dylibs)}")

    new_syms = sorted(
        set(new_prof.get("sensitive_imports") or []) - set(ref_prof.get("sensitive_imports") or [])
    )
    if new_syms:
        alerts.append(f"[NEW SENSITIVE OS IMPORTS] {name} added symbols: {', '.join(new_syms[:12])}")

    new_bunfs = sorted(
        set(new_prof.get("bunfs_natives") or []) - set(ref_prof.get("bunfs_natives") or [])
    )
    if new_bunfs:
        alerts.append(f"[NEW EMBEDDED NATIVE MODULE] {name} bundled: {', '.join(new_bunfs)}")

    return alerts


def scan_unidentified_blobs(
    scan_roots: list[Path],
    *,
    known_hashes: dict[str, str],
    entropy_threshold: float = 7.5,
    min_blob_bytes: int = 4096,
) -> tuple[list[str], dict[str, str]]:
    """Passively detect ANY new binary, compiled executable, or high-entropy encrypted payload.

    Codename-agnostic: catches renamed encrypted blobs, unexpected `.bin`/`.node`/`.dylib`,
    and extensionless Mach-O/ELF executables. Returns (alerts, current_blob_hashes).
    """
    alerts: list[str] = []
    current_blobs: dict[str, str] = {}

    for root in scan_roots:
        if not root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dp = Path(dirpath)
            dirnames[:] = [d for d in dirnames if d not in IGNORED_AGENT_SUBDIRS]
            for fn in filenames:
                if fn.startswith("."):
                    continue
                fp = dp / fn
                if fp.is_symlink() or not fp.is_file():
                    continue
                ext = fp.suffix.lower()
                if ext in KNOWN_COMPRESSED_EXTS:
                    continue
                try:
                    st = fp.stat()
                    size = st.st_size
                except OSError:
                    continue

                is_bin_ext = ext in BINARY_EXTS
                is_compiled = (size >= min_blob_bytes) and (is_bin_ext or ext == "" or bool(st.st_mode & 0o111)) and is_compiled_binary(fp)
                is_high_entropy = False
                ent = 0.0
                if (is_bin_ext or size >= min_blob_bytes) and size <= 32 * 1024 * 1024:
                    if is_bin_ext or ext in ("", ".tmp", ".cache", ".idx", ".obj", ".so"):
                        try:
                            with fp.open("rb") as f:
                                sample = f.read(65536)
                            ent = shannon_entropy(sample)
                            is_high_entropy = size >= min_blob_bytes and ent >= entropy_threshold
                        except OSError:
                            continue

                if is_bin_ext or is_compiled or is_high_entropy:
                    key = str(fp)
                    digest = sha256_file(fp)
                    current_blobs[key] = digest
                    prev = known_hashes.get(key)
                    if prev is None:
                        if is_high_entropy:
                            tag = f"high-entropy={ent:.2f}"
                        elif is_compiled and not is_bin_ext:
                            tag = "compiled-binary"
                        else:
                            tag = f"ext={ext}"
                        alerts.append(f"[UNIDENTIFIED BLOB] New binary/encrypted file ({tag}, {size}B): {fp}")
                    elif prev != digest:
                        alerts.append(f"[MODIFIED BLOB] Binary/encrypted file changed: {fp}")

    return alerts, current_blobs
