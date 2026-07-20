#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────
# Security Auditor — Run an Audit
# ──────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
VENV_DIR="${PROJECT_DIR}/venv"

# Colors
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

# ─── Help ───────────────────────────────────────────────────────
usage() {
    echo "Security Auditor — Run an Audit"
    echo ""
    echo "Usage:"
    echo "  $0 --target <url> [options]"
    echo ""
    echo "Required:"
    echo "  --target, -t   Target URL or endpoint to audit"
    echo ""
    echo "Options:"
    echo "  --profile, -p     Scanning profile (quick, standard, thorough)"
    echo "  --output, -o      Output format (table, json, markdown)"
    echo "  --api             Start in API server mode"
    echo "  --port            API server port (default: 8080)"
    echo "  --verbose, -v     Enable verbose logging"
    echo "  --help, -h        Show this help"
    echo ""
    echo "Examples:"
    echo "  $0 --target http://localhost:3000"
    echo "  $0 --target https://api.example.com --profile thorough --output json"
    echo "  $0 --api --port 8080"
    echo ""
    exit 0
}

# ─── Parse Arguments ───────────────────────────────────────────
TARGET=""
PROFILE="standard"
OUTPUT="table"
API_MODE=false
API_PORT=8080
VERBOSE=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target|-t)     TARGET="$2";   shift 2 ;;
        --profile|-p)    PROFILE="$2";  shift 2 ;;
        --output|-o)     OUTPUT="$2";   shift 2 ;;
        --api)           API_MODE=true; shift ;;
        --port)          API_PORT="$2"; shift 2 ;;
        --verbose|-v)    VERBOSE=true;  shift ;;
        --help|-h)       usage ;;
        *)               echo "Unknown option: $1"; usage ;;
    esac
done

# ─── Validate ──────────────────────────────────────────────────
if [ "$API_MODE" = false ] && [ -z "$TARGET" ]; then
    echo "Error: --target is required"
    usage
fi

# ─── Activate Virtual Environment ──────────────────────────────
if [ -d "$VENV_DIR" ]; then
    source "${VENV_DIR}/bin/activate" 2>/dev/null || source "${VENV_DIR}/Scripts/activate" 2>/dev/null || true
fi

cd "$PROJECT_DIR"

# ─── Build Command ──────────────────────────────────────────────
CMD="python -m src.main"

if [ "$API_MODE" = true ]; then
    CMD="$CMD --api --port $API_PORT"
    echo -e "${BLUE}[INFO]${NC} Starting API server on port $API_PORT..."
else
    CMD="$CMD --target '$TARGET' --profile $PROFILE --output $OUTPUT"
    if [ "$VERBOSE" = true ]; then
        CMD="$CMD --verbose"
    fi
    echo -e "${GREEN}[INFO]${NC} Running audit..."
    echo -e "  Target : $TARGET"
    echo -e "  Profile: $PROFILE"
    echo -e "  Output  : $OUTPUT"
    echo ""
fi

# ─── Run ───────────────────────────────────────────────────────
eval "$CMD"
