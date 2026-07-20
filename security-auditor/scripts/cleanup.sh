#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────
# Security Auditor — Cleanup Script
# Removes temporary files, logs, and resets the environment.
# ──────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info()  { echo -e "${BLUE}[INFO]${NC}  $1"; }
log_ok()    { echo -e "${GREEN}[OK]${NC}    $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $1"; }

echo ""
echo -e "${BLUE}═══════════════════════════════════════════════════${NC}"
echo -e "${BLUE}  Security Auditor - Cleanup${NC}"
echo -e "${BLUE}═══════════════════════════════════════════════════${NC}"
echo ""

# ─── Parse Options ──────────────────────────────────────────────
CLEAN_ALL=false
CLEAN_LOGS=false
CLEAN_CACHE=false
CLEAN_REPORTS=false
CLEAN_VENV=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --all)       CLEAN_ALL=true; shift ;;
        --logs)      CLEAN_LOGS=true; shift ;;
        --cache)     CLEAN_CACHE=true; shift ;;
        --reports)   CLEAN_REPORTS=true; shift ;;
        --venv)      CLEAN_VENV=true; shift ;;
        --help|-h)
            echo "Usage: $0 [--all] [--logs] [--cache] [--reports] [--venv]"
            exit 0 ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
done

if [ "$CLEAN_ALL" = true ]; then
    CLEAN_LOGS=true
    CLEAN_CACHE=true
    CLEAN_REPORTS=true
    CLEAN_VENV=true
fi

# ─── Clean Logs ─────────────────────────────────────────────────
if [ "$CLEAN_LOGS" = true ]; then
    log_info "Cleaning logs..."
    rm -rf "${PROJECT_DIR}/logs/"*.log "${PROJECT_DIR}/logs/"*.log.* 2>/dev/null
    log_ok "Logs cleaned"
fi

# ─── Clean Cache ────────────────────────────────────────────────
if [ "$CLEAN_CACHE" = true ]; then
    log_info "Cleaning caches..."
    rm -rf "${PROJECT_DIR}/__pycache__" 2>/dev/null
    rm -rf "${PROJECT_DIR}/src/"__pycache__ 2>/dev/null
    rm -rf "${PROJECT_DIR}/.pytest_cache" 2>/dev/null
    find "${PROJECT_DIR}" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null
    find "${PROJECT_DIR}" -type f -name "*.pyc" -delete 2>/dev/null
    find "${PROJECT_DIR}" -type f -name "*.pyo" -delete 2>/dev/null
    rm -rf "${PROJECT_DIR}/tmp/"* 2>/dev/null
    log_ok "Caches cleaned"
fi

# ─── Clean Reports ──────────────────────────────────────────────
if [ "$CLEAN_REPORTS" = true ]; then
    log_info "Cleaning reports..."
    rm -rf "${PROJECT_DIR}/reports/"* 2>/dev/null
    log_ok "Reports cleaned"
fi

# ─── Clean Virtual Environment ──────────────────────────────────
if [ "$CLEAN_VENV" = true ]; then
    log_info "Removing virtual environment..."
    if [ -d "${PROJECT_DIR}/venv" ]; then
        rm -rf "${PROJECT_DIR}/venv"
        log_ok "Virtual environment removed"
    else
        log_info "No virtual environment found"
    fi
fi

# ─── Completion ─────────────────────────────────────────────────
echo ""
log_ok "Cleanup complete!"
<｜｜DSML｜｜parameter name="content" string="true">
