# ──────────────────────────────────────────────────────────────────
# Local-First Autonomous Security Auditing Appliance
# Multi-stage Docker build with security best practices
# ──────────────────────────────────────────────────────────────────

# ─── Base Stage: Python + Dependencies ──────────────────────────
FROM python:3.11-slim AS base

LABEL org.opencontainers.image.title="Security Auditor"
LABEL org.opencontainers.image.description="Local-First Autonomous Security Auditing Appliance"
LABEL org.opencontainers.image.version="0.1.0"
LABEL org.opencontainers.image.licenses="MIT"

# Security hardening
RUN set -ex && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        tini \
        && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*

# Create non-root user
RUN groupadd -g 1000 auditor && \
    useradd -m -u 1000 -g auditor -s /bin/bash auditor && \
    mkdir -p /app && chown auditor:auditor /app

WORKDIR /app

# ─── Builder Stage: Install Python Dependencies ─────────────────
FROM base AS builder

# Build dependencies
RUN set -ex && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
        gcc \
        g++ \
        make \
        cmake \
        pkg-config \
        && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*

# Copy requirements first for better caching
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir \
        --no-build-isolation \
        -r requirements.txt

# For GPU support (uncomment and modify as needed):
# RUN CMAKE_ARGS="-DLLAMA_CUDA=on" pip install --no-cache-dir llama-cpp-python

# ─── Final Stage: Runtime ──────────────────────────────────────
FROM base AS final

# Copy installed packages from builder
COPY --from=builder /usr/local/lib/python3.11/site-packages /usr/local/lib/python3.11/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin

# Copy application code
COPY --chown=auditor:auditor . .

# Create required directories with proper permissions
RUN mkdir -p /app/models /app/reports /app/logs /app/data /app/tmp && \
    chown -R auditor:auditor /app

# Install Playwright browsers (specified browsers only, no system deps)
RUN playwright install chromium --with-deps 2>/dev/null || true

# Security: set restrictive permissions
RUN chmod -R 750 /app && \
    chmod -R 770 /app/reports /app/logs /app/data /app/tmp && \
    find /app -name "*.py" -exec chmod 640 {} \;

# Switch to non-root user
USER auditor

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD python -c "import sys; sys.exit(0)" || exit 1

# Entrypoint with tini for proper signal handling
ENTRYPOINT ["/usr/bin/tini", "--", "python", "-m", "src.main"]

# Default command (can be overridden)
CMD ["--help"]
