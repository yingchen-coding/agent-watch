#!/usr/bin/env bash
# Install agent-watchdog hooks + daily/WatchPaths LaunchAgent on macOS (pure Python stdlib, zero external deps).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${AGENT_WATCHDOG_PYTHON:-/usr/bin/python3}"
HOOK_PATH="$HOME/.claude/hooks/claude-integrity-watch.py"
SETTINGS_PATH="$HOME/.claude/settings.json"
PLIST_PATH="$HOME/Library/LaunchAgents/com.agent-watch.daemon.plist"

mkdir -p "$HOME/.claude/hooks" "$HOME/.claude/state" "$HOME/Library/LaunchAgents"

# 1. Copy agent_watchdog package + launcher into ~/.claude/hooks/ (outside TCC-protected ~/Documents so launchd runs cleanly!)
rm -rf "$HOME/.claude/hooks/agent_watchdog"
cp -R "$REPO_DIR/agent_watchdog" "$HOME/.claude/hooks/agent_watchdog"
find "$HOME/.claude/hooks/agent_watchdog" -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true

cat > "$HOOK_PATH" <<'PY'
#!/usr/bin/env python3
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from agent_watchdog.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
PY
chmod +x "$HOOK_PATH"

# 2. Wire SessionStart (--hook) and PreToolUse (.*, --guard) into ~/.claude/settings.json
"$PY" - "$SETTINGS_PATH" "$HOOK_PATH" <<'PY'
from __future__ import annotations
import json, sys
from pathlib import Path

spath, hpath = Path(sys.argv[1]), sys.argv[2]
data = json.loads(spath.read_text(encoding="utf-8")) if spath.is_file() else {}
hooks = data.setdefault("hooks", {})

def ensure_entry(event: str, cmd: str, matcher: str | None = None) -> None:
    arr = hooks.setdefault(event, [])
    for item in arr:
        for h in (item.get("hooks") or []):
            if h.get("command") == cmd or "claude-integrity-watch.py" in str(h.get("command", "")):
                h["command"] = cmd
                return
    entry = {"hooks": [{"type": "command", "command": cmd}]}
    if matcher is not None:
        entry["matcher"] = matcher
        arr.insert(0, entry)
    else:
        arr.insert(0, entry)

ensure_entry("SessionStart", f"/usr/bin/python3 {hpath} --hook")
ensure_entry("PreToolUse", f"/usr/bin/python3 {hpath} --guard", matcher=".*")
spath.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
PY

# 3. Install daily (09:05) + WatchPaths LaunchAgent
cat > "$PLIST_PATH" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.agent-watch.daemon</string>
    <key>ProgramArguments</key>
    <array>
        <string>$PY</string>
        <string>$HOOK_PATH</string>
        <string>--watch</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>StartCalendarInterval</key>
    <dict>
        <key>Hour</key>
        <integer>9</integer>
        <key>Minute</key>
        <integer>5</integer>
    </dict>
    <key>WatchPaths</key>
    <array>
        <string>$HOME/.local/share/claude/versions</string>
        <string>$HOME/.local/bin</string>
        <string>/Applications</string>
        <string>$HOME/Applications</string>
        <string>$HOME/.claude/hooks</string>
        <string>$HOME/.claude/plugins</string>
        <string>$HOME/.claude/settings.json</string>
        <string>$HOME/Library/LaunchAgents</string>
    </array>
    <key>StandardOutPath</key>
    <string>$HOME/.claude/state/watchdog-launchd.out.log</string>
    <key>StandardErrorPath</key>
    <string>$HOME/.claude/state/watchdog-launchd.err.log</string>
</dict>
</plist>
PL
plutil -lint "$PLIST_PATH"

# 4. Initialize clean baseline & reload LaunchAgent
"$PY" "$HOOK_PATH" --accept --check
UID_NUM="$(id -u)"
launchctl bootout "gui/$UID_NUM/com.agent-watch.daemon" 2>/dev/null || true
launchctl bootstrap "gui/$UID_NUM" "$PLIST_PATH"
echo "Installed agent-watchdog cleanly."
