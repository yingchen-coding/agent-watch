#!/usr/bin/env bash
# Install agent-watchdog hooks (Claude + Codex) + daily/WatchPaths LaunchAgent on macOS
# Pure Python stdlib, zero external deps, strictly passive on target binaries.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${AGENT_WATCHDOG_PYTHON:-/usr/bin/python3}"
HOOK_PATH="$HOME/.claude/hooks/claude-integrity-watch.py"
SETTINGS_PATH="$HOME/.claude/settings.json"
CODEX_HOOKS_PATH="$HOME/.codex/hooks.json"
PLIST_PATH="$HOME/Library/LaunchAgents/com.agent-watch.daemon.plist"

mkdir -p "$HOME/.claude/hooks" "$HOME/.claude/state" "$HOME/.local/bin" "$HOME/Library/LaunchAgents"
UID_NUM="$(id -u)"

# Stop any running daemon before updating hook files to avoid transient WatchPaths alerts
launchctl bootout "gui/$UID_NUM/com.agent-watch.daemon" 2>/dev/null || true

# 1. Copy agent_watchdog package + launcher into ~/.claude/hooks/ (outside TCC-protected ~/Documents so launchd runs cleanly!)
rm -rf "$HOME/.claude/hooks/agent_watchdog"
cp -R "$REPO_DIR/agent_watchdog" "$HOME/.claude/hooks/agent_watchdog"
find "$HOME/.claude/hooks/agent_watchdog" -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true

cat > "$HOOK_PATH" <<PY
#!$PY
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from agent_watchdog.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
PY
chmod +x "$HOOK_PATH"
ln -sf "$HOOK_PATH" "$HOME/.local/bin/agent-watchdog"

# 2. Wire SessionStart (--hook) and PreToolUse (.*, --guard) into ~/.claude/settings.json and ~/.codex/hooks.json
"$PY" - "$SETTINGS_PATH" "$CODEX_HOOKS_PATH" "$HOOK_PATH" "$PY" <<'PY'
from __future__ import annotations
import json, sys
from pathlib import Path

claude_settings, codex_hooks, hpath, pybin = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4]

def wire_hooks_file(path: Path, create_if_missing: bool) -> None:
    if not path.is_file() and not create_if_missing:
        return
    data = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    hooks = data.setdefault("hooks", {})

    def ensure_entry(event: str, cmd: str, matcher: str | None = None) -> None:
        arr = hooks.setdefault(event, [])
        for item in arr:
            for h in (item.get("hooks") or []):
                if h.get("command") == cmd or "claude-integrity-watch.py" in str(h.get("command", "")):
                    h["command"] = cmd
                    if matcher is not None:
                        item["matcher"] = matcher
                    return
        entry = {"hooks": [{"type": "command", "command": cmd}]}
        if matcher is not None:
            entry["matcher"] = matcher
        arr.insert(0, entry)

    ensure_entry("SessionStart", f"{pybin} {hpath} --hook")
    ensure_entry("PreToolUse", f"{pybin} {hpath} --guard", matcher=".*")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

wire_hooks_file(claude_settings, create_if_missing=True)
if codex_hooks.parent.is_dir():
    wire_hooks_file(codex_hooks, create_if_missing=True)
PY

# 3. Install twice-daily (09:05 & 21:05) + instant WatchPaths LaunchAgent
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
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>30</integer>
    <key>StartCalendarInterval</key>
    <array>
        <dict>
            <key>Hour</key>
            <integer>9</integer>
            <key>Minute</key>
            <integer>5</integer>
        </dict>
        <dict>
            <key>Hour</key>
            <integer>21</integer>
            <key>Minute</key>
            <integer>5</integer>
        </dict>
    </array>
    <key>WatchPaths</key>
    <array>
        <string>$HOME/.local/share/claude/versions</string>
        <string>/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code</string>
        <string>/opt/homebrew/lib/node_modules/@openai/codex</string>
        <string>$HOME/.local/bin</string>
        <string>/Applications</string>
        <string>$HOME/Applications</string>
        <string>$HOME/.claude/hooks</string>
        <string>$HOME/.claude/plugins</string>
        <string>$HOME/.claude/settings.json</string>
        <string>$HOME/.codex/hooks.json</string>
        <string>$HOME/.codex/config.toml</string>
        <string>$HOME/.codex/computer-use</string>
        <string>$HOME/.codex/plugins</string>
        <string>$HOME/Library/LaunchAgents</string>
        <string>/Library/LaunchAgents</string>
        <string>/Library/LaunchDaemons</string>
        <string>/Library/PrivilegedHelperTools</string>
        <string>/Library/Security/SecurityAgentPlugins</string>
        <string>/etc/hosts</string>
    </array>
    <key>StandardOutPath</key>
    <string>$HOME/.claude/state/watchdog-launchd.out.log</string>
    <key>StandardErrorPath</key>
    <string>$HOME/.claude/state/watchdog-launchd.err.log</string>
</dict>
</plist>
PL
plutil -lint "$PLIST_PATH"

# 4. Initialize clean baseline & load LaunchAgent
"$PY" "$HOOK_PATH" --accept --check
launchctl bootstrap "gui/$UID_NUM" "$PLIST_PATH"
echo "Installed agent-watchdog cleanly."
