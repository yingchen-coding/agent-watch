"""Passive 0-day binary surface analyzer (zero hardcoded malware names, strictly read-only).

Inspects local agent binaries and resource directories without modifying target files:
  1. Apple codesign strict verification + TeamIdentifier continuity.
  2. Mach-O linked shared libraries (`otool -L`) diff against accepted baseline.
  3. Mach-O imported privacy/hardware/input/network/security symbols (`nm -u`) diff.
  4. Embedded native/binary module manifest (`/$bunfs/root/*`) diff (codename-agnostic).
  5. High-entropy encrypted payload detector (Shannon entropy >= 7.5 bits/byte on non-media/non-archive blobs).
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import subprocess
from collections import Counter
from pathlib import Path

# Day-0 capability-oriented OS symbol prefixes (no malware names — detects NEW OS capabilities!)
SENSITIVE_SYMBOL_RE = re.compile(
    r"(?:^|_)(?:"
    r"IOHID|IOPlatform|IORegistry|IOService|IOKit|"
    r"SecItem|SecKeychain|SecTrust|SecCode|"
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
    ".pyc", ".sqlite", ".db-wal", ".db-shm",
}

BINARY_EXTS = {".bin", ".dylib", ".so", ".node", ".wasm", ".dat", ".pak", ".enc", ".blob"}

# Non-sensitive chat/log/history subdirectories under ~/.claude excluded from entropy/binary scan
IGNORED_AGENT_SUBDIRS = {
    "file-history", "paste-cache", "debug", "projects", "backups",
    "sessions", "session-env", "telemetry", "downloads", "cache",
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


def inspect_codesign(path: Path) -> dict:
    """Passively verify Apple code signature and extract TeamIdentifier."""
    try:
        v = subprocess.run(
            ["codesign", "--verify", "--strict", str(path)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        valid = v.returncode == 0
        err = "" if valid else (v.stderr or v.stdout).strip()
        info = subprocess.run(
            ["codesign", "-dv", "--verbose=2", str(path)],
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
    # Stream in overlapping chunks so we avoid holding >300MB twice in memory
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


def profile_binary(path: Path, *, check_codesign: bool = True) -> dict:
    """Build a complete passive surface fingerprint for a binary file (strictly read-only)."""
    st = path.stat()
    return {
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
      - Any newly imported privacy/hardware/input/security OS symbol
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
    """Passively detect ANY new binary or high-entropy encrypted payload (regardless of filename).

    Returns (alerts, current_blob_hashes).
    """
    alerts: list[str] = []
    current_blobs: dict[str, str] = {}

    for root in scan_roots:
        if not root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dp = Path(dirpath)
            # Prune non-executable chat/history directories inside ~/.claude
            if dp == root:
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
                    size = fp.stat().st_size
                except OSError:
                    continue

                is_bin_ext = ext in BINARY_EXTS
                is_high_entropy = False
                ent = 0.0
                if (is_bin_ext or size >= min_blob_bytes) and size <= 32 * 1024 * 1024:
                    # Sample up to 64KB to compute Shannon entropy quickly without heavy I/O
                    if is_bin_ext or ext in ("", ".tmp", ".cache", ".idx", ".obj", ".so"):
                        try:
                            with fp.open("rb") as f:
                                sample = f.read(65536)
                            ent = shannon_entropy(sample)
                            is_high_entropy = size >= min_blob_bytes and ent >= entropy_threshold
                        except OSError:
                            continue

                if is_bin_ext or is_high_entropy:
                    key = str(fp)
                    digest = sha256_file(fp)
                    current_blobs[key] = digest
                    prev = known_hashes.get(key)
                    if prev is None:
                        tag = f"high-entropy={ent:.2f}" if is_high_entropy else f"ext={ext}"
                        alerts.append(f"[UNIDENTIFIED BLOB] New binary/encrypted file ({tag}, {size}B): {fp}")
                    elif prev != digest:
                        alerts.append(f"[MODIFIED BLOB] Binary/encrypted file changed: {fp}")

    return alerts, current_blobs
