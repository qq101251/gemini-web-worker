#!/usr/bin/env bash
# Idempotent macOS / Linux installer for gemini-web-worker.
# - Installs executable wrapper ~/.local/bin/web-worker pointing to this repository's tools/web_worker.py.
# - Initializes ~/.orca/gemini-web-worker/config.json with a 32-byte CSPRNG secret_path and chmod 600
#   (NEVER overwrites an existing config file).
# - Optionally installs skill/gemini-web-worker/SKILL.md (--install-skill; preserves existing unless --force-skill).
# - Never modifies firewall, proxy/VPN, or unrelated system services.

set -euo pipefail

INSTALL_SKILL=0
FORCE_SKILL=0
BACKEND="bridge"
HOME_DIR="${HOME:-}"
CONFIG_PATH=""
BIN_DIR=""

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

Options:
  --install-skill          Copy skill/gemini-web-worker/SKILL.md to ~/.agents/skills/gemini-web-worker/
  --force-skill            Overwrite existing SKILL.md when --install-skill is set
  --backend <bridge|dc>    Default backend for newly initialized config.json (default: bridge)
  --home-dir <path>        Override target home directory (default: $HOME)
  --config <path>          Override config.json path (default: $GWW_CONFIG or <home>/.orca/gemini-web-worker/config.json)
  --bin-dir <path>         Override wrapper install directory (default: <home>/.local/bin)
  -h, --help               Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install-skill)
      INSTALL_SKILL=1
      shift
      ;;
    --force-skill)
      FORCE_SKILL=1
      shift
      ;;
    --backend)
      if [[ $# -lt 2 ]]; then
        echo "[error] --backend requires a value (bridge or dc)" >&2
        exit 2
      fi
      BACKEND="$2"
      shift 2
      ;;
    --home-dir)
      if [[ $# -lt 2 ]]; then
        echo "[error] --home-dir requires a path" >&2
        exit 2
      fi
      HOME_DIR="$2"
      shift 2
      ;;
    --config)
      if [[ $# -lt 2 ]]; then
        echo "[error] --config requires a path" >&2
        exit 2
      fi
      CONFIG_PATH="$2"
      shift 2
      ;;
    --bin-dir)
      if [[ $# -lt 2 ]]; then
        echo "[error] --bin-dir requires a path" >&2
        exit 2
      fi
      BIN_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[error] Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$BACKEND" != "bridge" && "$BACKEND" != "dc" ]]; then
  echo "[error] Invalid --backend '$BACKEND' (expected 'bridge' or 'dc')" >&2
  exit 2
fi

if [[ -z "$HOME_DIR" ]]; then
  echo "[error] HOME is empty; pass --home-dir <path>" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WEB_WORKER_PY="$SCRIPT_DIR/tools/web_worker.py"
SKILL_SRC="$SCRIPT_DIR/skill/gemini-web-worker/SKILL.md"

if [[ ! -f "$WEB_WORKER_PY" ]]; then
  echo "[error] Missing tool script: $WEB_WORKER_PY" >&2
  exit 1
fi

PYTHON_BIN=""
for cand in python3 python; do
  if command -v "$cand" >/dev/null 2>&1; then
    if "$cand" -B -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
      PYTHON_BIN="$cand"
      break
    fi
  fi
done

if [[ -z "$PYTHON_BIN" ]]; then
  echo "[error] Python 3.11+ was not found on PATH. Please install Python 3.11+ first." >&2
  exit 1
fi

echo "[ok] Python 3.11+ detected: $(command -v "$PYTHON_BIN")"

if [[ -z "$BIN_DIR" ]]; then
  BIN_DIR="$HOME_DIR/.local/bin"
fi

if [[ -z "$CONFIG_PATH" ]]; then
  if [[ -n "${GWW_CONFIG:-}" ]]; then
    CONFIG_PATH="$GWW_CONFIG"
  else
    CONFIG_PATH="$HOME_DIR/.orca/gemini-web-worker/config.json"
  fi
fi

# 1. Install executable wrapper
mkdir -p "$BIN_DIR"
WRAPPER_PATH="$BIN_DIR/web-worker"
ESCAPED_SCRIPT="$(printf '%s' "$WEB_WORKER_PY" | sed "s/'/'\\\\''/g")"
cat >"$WRAPPER_PATH" <<EOF
#!/usr/bin/env sh
exec $PYTHON_BIN -B '$ESCAPED_SCRIPT' "\$@"
EOF
chmod 755 "$WRAPPER_PATH"
echo "[ok] Installed CLI wrapper: $WRAPPER_PATH"

# 2. Initialize config.json if absent (never overwrite existing config)
if [[ -f "$CONFIG_PATH" ]]; then
  echo "[skip] Existing config preserved (not overwritten): $CONFIG_PATH"
else
  CFG_DIR="$(dirname "$CONFIG_PATH")"
  mkdir -p "$CFG_DIR"
  chmod 700 "$CFG_DIR" 2>/dev/null || true
  "$PYTHON_BIN" -B - "$CONFIG_PATH" "$BACKEND" <<'PYEOF'
import json
import os
from pathlib import Path
import secrets
import sys

cfg_path = Path(sys.argv[1])
backend = sys.argv[2]
token = secrets.token_hex(32)
secret_path = f"/mcp/{token}"
public_url = f"https://mcp.example.com{secret_path}" if backend == "bridge" else ""
state_dir = str(cfg_path.parent / "state")

cfg = {
    "local_host": "127.0.0.1",
    "local_port": 18791,
    "remote_ssh_host": "",
    "remote_port": 18791,
    "secret_path": secret_path,
    "public_url": public_url,
    "bridge_app_name": "Orca Local Worktree Bridge",
    "dc_app_name": "Desktop Commander Remote Mcp",
    "state_dir": state_dir,
    "default_backend": backend,
    "default_model": "neon",
    "accounts": [0, 1],
}

tmp_path = cfg_path.with_suffix(".json.tmp")
fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
    handle.write(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n")
os.replace(tmp_path, cfg_path)
try:
    os.chmod(cfg_path, 0o600)
except OSError:
    pass
PYEOF
  echo "[ok] Created config with 32-byte random secret_path (chmod 600): $CONFIG_PATH"
fi

# 3. Optional skill install
if [[ "$INSTALL_SKILL" -eq 1 ]]; then
  if [[ ! -f "$SKILL_SRC" ]]; then
    echo "[error] Missing skill source: $SKILL_SRC" >&2
    exit 1
  fi
  SKILL_DST_DIR="$HOME_DIR/.agents/skills/gemini-web-worker"
  SKILL_DST="$SKILL_DST_DIR/SKILL.md"
  if [[ -f "$SKILL_DST" && "$FORCE_SKILL" -eq 0 ]]; then
    echo "[skip] Existing skill preserved (pass --force-skill to overwrite): $SKILL_DST"
  else
    mkdir -p "$SKILL_DST_DIR"
    cp "$SKILL_SRC" "$SKILL_DST"
    echo "[ok] Installed skill: $SKILL_DST"
  fi
fi

# 4. Verify CLI wrapper works
"$WRAPPER_PATH" --help >/dev/null
echo "[ok] Verified: web-worker --help exited 0"

# 5. PATH hint
case ":${PATH:-}:" in
  *":$BIN_DIR:"*) ;;
  *)
    echo ""
    echo "[hint] '$BIN_DIR' is not currently in PATH."
    echo "       Add this line to your ~/.zshrc or ~/.bashrc:"
    echo "       export PATH=\"$BIN_DIR:\$PATH\""
    ;;
esac

echo ""
echo "Next steps:"
echo "  1. Edit $CONFIG_PATH to set your real 'accounts' indices and 'public_url' (or set default_backend='dc')."
echo "  2. Follow README.md (Route A or Route B) to bind the custom MCP app in Gemini Web."
echo "  3. Run: web-worker doctor --json"
