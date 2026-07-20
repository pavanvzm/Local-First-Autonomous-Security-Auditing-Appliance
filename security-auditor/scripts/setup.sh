#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────
# Local-First Autonomous Security Auditing Appliance — Setup Script
# ──────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
VENV_DIR="${PROJECT_DIR}/venv"
MODELS_DIR="${PROJECT_DIR}/models"
CONFIG_DIR="${PROJECT_DIR}/config"
REPORTS_DIR="${PROJECT_DIR}/reports"
LOGS_DIR="${PROJECT_DIR}/logs"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info()  { echo -e "${BLUE}[INFO]${NC}  $1"; }
log_ok()    { echo -e "${GREEN}[OK]${NC}    $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

echo ""
echo -e "${BLUE}═══════════════════════════════════════════════════${NC}"
echo -e "${BLUE}  Security Auditor - Setup Script${NC}"
echo -e "${BLUE}═══════════════════════════════════════════════════${NC}"
echo ""

# ─── Check Prerequisites ───────────────────────────────────────

log_info "Checking prerequisites..."

# Python version check
if command -v python3 &>/dev/null; then
    PYTHON="python3"
elif command -v python &>/dev/null; then
    PYTHON="python"
else
    log_error "Python 3 not found. Please install Python 3.10+."
    exit 1
fi

PYTHON_VERSION=$($PYTHON --version 2>&1 | cut -d' ' -f2)
log_info "Python version: $PYTHON_VERSION"

# Check Python version is 3.10+
PYTHON_MAJOR=$($PYTHON -c "import sys; print(sys.version_info.major)")
PYTHON_MINOR=$($PYTHON -c "import sys; print(sys.version_info.minor)")
if [ "$PYTHON_MAJOR" -lt 3 ] || ([ "$PYTHON_MAJOR" -eq 3 ] && [ "$PYTHON_MINOR" -lt 10 ]); then
    log_error "Python 3.10+ required. Found: $PYTHON_VERSION"
    exit 1
fi
log_ok "Python version OK"

# Docker check (optional)
if command -v docker &>/dev/null; then
    log_ok "Docker found: $(docker --version)"
else
    log_warn "Docker not found. Neo4j will need to be set up manually."
fi

# Git check (optional)
if command -v git &>/dev/null; then
    log_ok "Git found: $(git --version)"
else
    log_warn "Git not found."
fi

# ─── Create Required Directories ───────────────────────────────

log_info "Creating directory structure..."
mkdir -p "$MODELS_DIR" "$REPORTS_DIR" "$LOGS_DIR"
log_ok "Directories created"

# ─── Create Virtual Environment ─────────────────────────────────

log_info "Setting up Python virtual environment..."
if [ -d "$VENV_DIR" ]; then
    log_info "Virtual environment already exists. Skipping."
else
    $PYTHON -m venv "$VENV_DIR"
    log_ok "Virtual environment created at $VENV_DIR"
fi

# Activate virtual environment
source "${VENV_DIR}/bin/activate" || source "${VENV_DIR}/Scripts/activate" 2>/dev/null || true
log_ok "Virtual environment activated"

# ─── Install Python Dependencies ───────────────────────────────

log_info "Installing Python dependencies..."
pip install --upgrade pip -q
if [ -f "${PROJECT_DIR}/requirements.txt" ]; then
    pip install -r "${PROJECT_DIR}/requirements.txt" -q
    log_ok "Dependencies installed"
else
    log_warn "requirements.txt not found. Skipping."
fi

# ─── Install Playwright Browsers ────────────────────────────────

log_info "Installing Playwright browsers..."
if command -v playwright &>/dev/null; then
    playwright install chromium --with-deps 2>/dev/null && log_ok "Playwright browser installed" || log_warn "Playwright install skipped (may need sudo)"
else
    log_warn "Playwright not found in PATH. Skipping browser installation."
fi

# ─── Copy Default Configuration ────────────────────────────────

log_info "Setting up configuration..."
if [ -f "${CONFIG_DIR}/default.yaml" ] && [ ! -f "${CONFIG_DIR}/local.yaml" ]; then
    cp "${CONFIG_DIR}/default.yaml" "${CONFIG_DIR}/local.yaml"
    log_info "Created local.yaml from defaults. Edit this file to customize."
    log_info "  → ${CONFIG_DIR}/local.yaml"
fi

# ─── Create .env from template ──────────────────────────────────

if [ ! -f "${PROJECT_DIR}/.env" ]; then
    cat > "${PROJECT_DIR}/.env" << 'EOF'
# Security Auditor Environment Configuration
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=changeme
MODEL_PATH=models/model.gguf
LOG_LEVEL=INFO
MAX_CONCURRENT_TASKS=4
EOF
    log_info "Created .env file from template"
    log_warn "⚠  IMPORTANT: Change the default NEO4J_PASSWORD in .env!"
fi

# ─── Start Neo4j (Docker) ──────────────────────────────────────

if command -v docker &>/dev/null; then
    log_info "Starting Neo4j via Docker Compose..."
    cd "$PROJECT_DIR"
    docker compose up -d neo4j 2>/dev/null && log_ok "Neo4j started" || log_warn "Docker Compose not available. Start Neo4j manually."
    cd "$SCRIPT_DIR"
fi

# ─── Done ──────────────────────────────────────────────────────

echo ""
echo -e "${GREEN}═══════════════════════════════════════════════════${NC}"
echo -e "${GREEN}  Setup Complete!${NC}"
echo -e "${GREEN}═══════════════════════════════════════════════════${NC}"
echo ""
echo -e "  Next steps:"
echo -e "  1. Activate the virtual environment:"
echo -e "     ${BLUE}source ${VENV_DIR}/bin/activate${NC}"
echo -e ""
echo -e "  2. Edit configuration:"
echo -e "     ${BLUE}${CONFIG_DIR}/local.yaml${NC}"
echo -e ""
echo -e "  3. Download a GGUF model:"
echo -e "     ${BLUE}mkdir -p ${MODELS_DIR} && cd ${MODELS_DIR}${NC}"
echo -e "     See config/models.yaml for recommended models"
echo -e ""
echo -e "  4. Run your first audit:"
echo -e "     ${BLUE}${PROJECT_DIR}/scripts/run_audit.sh --target http://localhost:3000${NC}"
echo ""
