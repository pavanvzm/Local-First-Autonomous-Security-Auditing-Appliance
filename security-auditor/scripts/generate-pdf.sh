#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────
# Security Auditor — PDF Setup Guide Generator
# ──────────────────────────────────────────────────────────────────
# Converts the SETUP_GUIDE.md into a professional PDF document
# suitable for printing, distribution, and compliance documentation.
#
# Requirements: pandoc, texlive (or basictex on macOS)
#
# Usage:
#   ./scripts/generate-pdf.sh                    # Generate PDF
#   ./scripts/generate-pdf.sh --output guide.pdf  # Custom output path
#   ./scripts/generate-pdf.sh --help              # Show help
# ──────────────────────────────────────────────────────────────────

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
DOCS_DIR="${PROJECT_DIR}/docs"
OUTPUT_FILE="${PROJECT_DIR}/Security-Auditor-Setup-Guide.pdf"

# Colors
GREEN='\033[0;32m'
BLUE='\033[0;34m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_info()  { echo -e "${BLUE}[INFO]${NC}  $1"; }
log_ok()    { echo -e "${GREEN}[OK]${NC}    $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

# ─── Parse Arguments ───────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --output|-o) OUTPUT_FILE="$2"; shift 2 ;;
        --help|-h)
            echo "Security Auditor — PDF Setup Guide Generator"
            echo ""
            echo "Usage: $0 [options]"
            echo ""
            echo "Options:"
            echo "  --output, -o <path>   Output PDF path (default: ./Security-Auditor-Setup-Guide.pdf)"
            echo "  --help, -h            Show this help"
            echo ""
            echo "Prerequisites:"
            echo "  - pandoc (https://pandoc.org/installing.html)"
            echo "  - LaTeX distribution:"
            echo "    Linux:   sudo apt-get install texlive-xetex texlive-latex-extra"
            echo "    macOS:   brew install --cask mactex"
            echo "    Windows: Install MiKTeX (https://miktex.org/)"
            exit 0 ;;
        *) log_error "Unknown option: $1"; exit 1 ;;
    esac
done

echo ""
echo -e "${BLUE}═══════════════════════════════════════════════════${NC}"
echo -e "${BLUE}  Security Auditor — PDF Generator${NC}"
echo -e "${BLUE}═══════════════════════════════════════════════════${NC}"
echo ""

# ─── Check Prerequisites ───────────────────────────────────────

log_info "Checking prerequisites..."

if ! command -v pandoc &>/dev/null; then
    log_error "pandoc not found. Please install it first."
    echo ""
    echo "  Linux (Ubuntu/Debian):"
    echo "    sudo apt-get install pandoc texlive-xetex texlive-latex-extra"
    echo ""
    echo "  macOS:"
    echo "    brew install pandoc"
    echo "    brew install --cask mactex"
    echo ""
    echo "  Windows:"
    echo "    choco install pandoc"
    echo "    Install MiKTeX from https://miktex.org/"
    echo ""
    exit 1
fi
log_ok "pandoc found: $(pandoc --version | head -1)"

# Check for LaTeX (xelatex or pdflatex)
PDF_ENGINE=""
if command -v xelatex &>/dev/null; then
    PDF_ENGINE="xelatex"
elif command -v pdflatex &>/dev/null; then
    PDF_ENGINE="pdflatex"
else
    log_warn "No LaTeX engine found. Attempting to use pandoc's HTML-to-PDF fallback."
    log_warn "Install texlive for better results: sudo apt-get install texlive-xetex texlive-latex-extra"
    PDF_ENGINE="pdflatex"  # Will use fallback
fi

if [ -n "$PDF_ENGINE" ]; then
    log_ok "LaTeX engine: $PDF_ENGINE"
fi

# ─── Check Source File ─────────────────────────────────────────

SOURCE_FILE="${DOCS_DIR}/SETUP_GUIDE.md"
if [ ! -f "$SOURCE_FILE" ]; then
    log_error "Source file not found: $SOURCE_FILE"
    exit 1
fi
log_ok "Source file found: SETUP_GUIDE.md"

# ─── Generate PDF ──────────────────────────────────────────────

log_info "Generating PDF..."
echo ""

# Build pandoc command with professional formatting options
PANDOC_CMD="pandoc \"$SOURCE_FILE\" \
    --pdf-engine=$PDF_ENGINE \
    --output=\"$OUTPUT_FILE\" \
    --from markdown+yaml_metadata_block+smart+fenced_code_blocks+backtick_code_blocks \
    --metadata title=\"Local-First Autonomous Security Auditing Appliance - Setup Guide\" \
    --metadata date=\"$(date +%B\ %Y)\" \
    --metadata toc=true \
    --metadata toc-depth=3 \
    --metadata numbersections=true \
    --metadata colorlinks=true \
    --highlight-style=tango \
    --variable=geometry:margin=1in \
    --variable=fontsize:11pt \
    --variable=mainfont:\"DejaVu Sans\" \
    --variable=monofont:\"DejaVu Sans Mono\" \
    --variable=fontenc:T1 \
    --variable=linkcolor:blue \
    --variable=filecolor:blue \
    --variable=urlcolor:blue \
    --variable=toccolor:gray \
    -V classoption=oneside"

# Execute pandoc
eval "$PANDOC_CMD" 2>&1 | grep -v "Warning: undefined" || true

# ─── Verify Output ─────────────────────────────────────────────

if [ -f "$OUTPUT_FILE" ]; then
    FILE_SIZE=$(du -h "$OUTPUT_FILE" | cut -f1)
    PAGE_COUNT=$(pdfinfo "$OUTPUT_FILE" 2>/dev/null | grep Pages | awk '{print $2}' || echo "N/A")

    echo ""
    log_ok "PDF generated successfully!"
    echo ""
    echo "  File:      $OUTPUT_FILE"
    echo "  Size:      $FILE_SIZE"
    echo "  Pages:     $PAGE_COUNT"
    echo ""
    echo -e "${GREEN}───────────────────────────────────────────────────────${NC}"
    echo -e "${GREEN}  PDF Guide is ready for printing and distribution!${NC}"
    echo -e "${GREEN}───────────────────────────────────────────────────────${NC}"
    echo ""
else
    log_error "PDF generation failed. Check the errors above."
    echo ""
    log_info "Troubleshooting tips:"
    echo "  1. Install missing LaTeX packages:"
    echo "     sudo apt-get install texlive-xetex texlive-latex-extra texlive-fonts-recommended"
    echo "  2. For macOS: brew install --cask mactex (full installation)"
    echo "  3. Try with --pdf-engine=pdflatex if xelatex fails"
    echo ""
    exit 1
fi
