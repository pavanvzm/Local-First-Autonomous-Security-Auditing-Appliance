---
title: "Local-First Autonomous Security Auditing Appliance"
subtitle: "Complete Setup & Deployment Guide"
author: "Security Auditor Team"
date: "July 2026"
version: "0.1.0"
geometry: margin=1in
fontsize: 11pt
toc: true
toc-depth: 3
numbersections: true
colorlinks: true
header-includes:
  - \usepackage{fancyhdr}
  - \pagestyle{fancy}
  - \fancyhead[L]{\leftmark}
  - \fancyhead[R]{Security Auditor v0.1.0}
---

\newpage

\pagenumbering{roman}

> **Document Version:** 1.0  
> **Last Updated:** July 20, 2026  
> **Classification:** Internal Use  
> **Audience:** Security Engineers, DevOps Teams, System Administrators  

\vspace{2em}

---

\newpage

\pagenumbering{arabic}

\newpage

# 1. Introduction

## 1.1 Overview

The **Local-First Autonomous Security Auditing Appliance** is a self-contained, air-gapped security auditing system designed for modern microservice ecosystems. It operates with zero external dependencies — all models, databases, and processing run entirely on local infrastructure.

---

### ✨ Core Capabilities

| # | Capability | Description |
|---|-----------|-------------|
| 1 | **Autonomous Topology Discovery** | Crawls Docker/Kubernetes configs, API documentation, and running services to build a live dependency graph stored in Neo4j |
| 2 | **Non-Destructive Red-Team Simulation** | Executes OWASP Top 10 test modules and custom DAST payloads — read-only by default, sandboxed destructive tests |
| 3 | **Local LLM-Powered Analysis** | Uses quantized Llama.cpp models (7B-70B parameters) for vulnerability assessment, CVSS scoring, risk prioritization, and patch generation |
| 4 | **Graph-Based Attack Path Analysis** | Neo4j-backed service dependency mapping enables automated attack path identification and access control vector analysis |
| 5 | **Defensive Coding Agent** | Generates secure code patches with test cases and formatted Git pull request descriptions automatically |
| 6 | **Comprehensive Reporting** | Produces detailed vulnerability reports, patch drafts, topology visualizations, and CI/CD-compatible output formats |

---

### 🎯 Target Audience

- **Security Engineers** — Automate routine security assessments and focus on high-priority findings
- **DevOps & SRE Teams** — Integrate security testing into CI/CD pipelines without external dependencies
- **Software Developers** — Receive actionable, auto-generated patches for discovered vulnerabilities
- **Compliance Officers** — Generate audit trails, evidence packages, and compliance reports

### ✅ Expected Outcomes

After completing this guide, you will be able to:

1. Deploy the complete auditing appliance on your infrastructure
2. Configure it for your specific microservice environment
3. Run comprehensive security audits using any scanning profile
4. Interpret findings, assess risks, and generate actionable reports
5. Apply auto-generated patches to fix discovered vulnerabilities

---

## 1.2 System Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        CLI / FastAPI Interface                           │
└────────────────────────────┬────────────────────────────────────────────┘
                             │
┌────────────────────────────▼────────────────────────────────────────────┐
│                          Orchestrator Layer                              │
│  ┌──────────────────────┐  ┌──────────────────────┐  ┌───────────────┐  │
│  │   Agent Manager      │  │   Workflow Engine    │  │   Event Bus   │  │
│  │   ─ Lifecycle mgmt   │  │   ─ Phase pipeline   │  │   ─ Pub/Sub   │  │
│  │   ─ Task scheduling  │  │   ─ Profile builder  │  │   ─ Tracing   │  │
│  │   ─ Error recovery   │  │   ─ Result agg.      │  │               │  │
│  └────────┬─────────────┘  └──────────┬───────────┘  └───────┬───────┘  │
└───────────┼───────────────────────────┼───────────────────────┼─────────┘
            │                           │                       │
┌───────────▼───────────────────────────▼───────────────────────▼─────────┐
│                            Agent Pool                                    │
│                                                                          │
│  ┌────────────────┐ ┌────────────────┐ ┌──────────────┐ ┌──────────────┐│
│  │  Crawler Agent │ │  Scanner Agent │ │ Analyzer    │ │  Patcher     ││
│  │  ─ Web crawl   │ │  ─ OWASP tests │ │ Agent       │ │  Agent       ││
│  │  ─ API discov. │ │  ─ Fuzzing     │ │  ─ LLM anal.│ │  ─ Code fix  ││
│  │  ─ Topology    │ │  ─ Payload gen │ │  ─ Risk asmt│ │  ─ PR gen    ││
│  └───────┬────────┘ └───────┬────────┘ └──────┬───────┘ └──────┬───────┘│
└──────────┼──────────────────┼──────────────────┼────────────────┼───────┘
           │                  │                  │                │
┌──────────▼──────────────────▼──────────────────▼────────────────▼───────┐
│                            Shared Services                               │
│                                                                          │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌────────────────┐  │
│  │    Neo4j     │ │  Local LLM   │ │  Embedding   │ │  File System   │  │
│  │  GraphDB     │ │  (llama.cpp) │ │  Engine      │ │  (cache/repts) │  │
│  └──────────────┘ └──────────────┘ └──────────────┘ └────────────────┘  │
└─────────────────────────────────────────────────────────────────────────┘
```

### Data Flow (End-to-End)

```
[Target Service] ──► [Crawler Agent] ──► [Scanner Agent] ──► [Analyzer Agent] ──► [Patcher Agent] ──► [Report]
       │                    │                   │                    │                    │
       └────────────────────┴───────────────────┴────────────────────┴────────────────────┘
                                                  │
                                           [Neo4j Database]
```

**Pipeline Phases:**

| Phase | Duration | Output |
|-------|----------|--------|
| **1. Crawl & Discover** | 30s-5min | Service topology, endpoints, API surface |
| **2. Scan & Test** | 2-30min | OWASP findings, fuzz results, payload analysis |
| **3. Analyze & Prioritize** | 30s-2min | CVSS scores, risk levels, FP-filtered findings |
| **4. Patch & Report** | 10s-1min | Code patches, test cases, PR descriptions |

---

\newpage

# 2. Prerequisites

## 2.1 Hardware Requirements

> ⚠️ **IMPORTANT:** These are the minimum requirements for the 7B parameter model. Using larger models (13B or 70B) requires proportionally more resources.

### Minimum Configuration (7B Model)

| Component | Specification | Notes |
|-----------|--------------|-------|
| **CPU** | 4 cores, x86_64 or ARM64 | Intel/AMD/Apple Silicon |
| **RAM** | 16 GB DDR4+ | 8 GB used by system + 8 GB for model |
| **Storage** | 50 GB SSD free space | For models, database, and reports |
| **Network** | 1 Gbps local connectivity | For target service access |
| **GPU** | Not required | CPU-only inference supported |

### Recommended Configuration (13B Model)

| Component | Specification | Notes |
|-----------|--------------|-------|
| **CPU** | 8+ cores | For parallel crawling and scanning |
| **RAM** | 32 GB DDR4+ | 16 GB for model + 16 GB for services |
| **Storage** | 100 GB NVMe SSD | Faster model loading and DB queries |
| **Network** | 10 Gbps | For multi-service environments |
| **GPU** | NVIDIA 8GB+ VRAM | CUDA 12+ compatible |

### Optimal Configuration (70B Model)

| Component | Specification |
|-----------|--------------|
| **CPU** | 16+ cores |
| **RAM** | 64 GB+ |
| **Storage** | 200 GB NVMe SSD |
| **Network** | 10 Gbps+ |
| **GPU** | NVIDIA 24GB+ VRAM (A4000, A5000, A100, H100) |

---

## 2.2 Software Requirements

### Operating Systems

| OS | Version | Support Level |
|---|---------|---------------|
| **Ubuntu** | 22.04 LTS or 24.04 LTS | ✅ Primary target, fully tested |
| **Debian** | 12+ | ✅ Fully supported |
| **RHEL** | 9+ | ✅ Supported |
| **macOS** | 13 (Ventura)+ | ✅ Supported (no GPU acceleration) |
| **Windows** | 10/11 via WSL2 | ⚠️ Limited support |
| **Other Linux** | Kernel 5.10+ | ⚠️ Untested but should work |

### Required Software

| Software | Version | Purpose | Installation Method |
|----------|---------|---------|-------------------|
| **Python** | 3.10+ (3.11 recommended) | Runtime | System package or pyenv |
| **Docker** | 24+ | Neo4j & containerized runs | Official Docker repo |
| **Docker Compose** | v2+ | Multi-container orchestration | Included with Docker |
| **Git** | 2.30+ | Version control | System package |
| **Playwright** | Latest (via pip) | Headless browser crawling | pip install |
| **Neo4j** | 5.x Community | Graph database | Docker container |
| **pip** | 23+ | Python package management | python3 -m pip |

---

## 2.3 Network Requirements

| Requirement | Specification | Reason |
|------------|--------------|--------|
| **Target Access** | HTTP/HTTPS reachable | Services must be accessible from the appliance |
| **Internet** | Not required | All processing is local and air-gapped |
| **DNS** | Local DNS resolution | For service discovery within your network |
| **Firewall Ports** | 7687 (Neo4j Bolt), 8080 (optional API) | For database and API access |
| **Isolation** | Recommended: Isolated VLAN | For security scanning activities |

> 💡 **Tip:** For production deployments, deploy the appliance in the same network segment as the services you want to audit to minimize latency and avoid firewall complications.

---

\newpage

# 3. Installation Steps

## 3.1 Step 1: Clone the Repository

Open a terminal and run:

```bash
git clone <your-repository-url>
cd security-auditor
```

> 📝 **Note:** Replace `<your-repository-url>` with the actual URL of your repository. If you received this document separately from the code, the URL should have been provided alongside.

**Verify the clone:**

```bash
ls -la
```

You should see the following structure:

```
config/     docs/       scripts/    src/        tests/
Dockerfile  README.md   docker-compose.yml  requirements.txt  .gitignore
```

---

## 3.2 Step 2: Set Up Python Virtual Environment

A virtual environment isolates Python dependencies and prevents conflicts with system packages.

### Create the Virtual Environment

```bash
python3 -m venv venv
```

> 💡 **What this does:** Creates an isolated Python environment in the `venv/` directory. All packages installed from now on will be contained here.

### Activate the Virtual Environment

**Linux / macOS:**
```bash
source venv/bin/activate
```

**Windows (WSL2):**
```bash
source venv/bin/activate
```

**Windows (Native, PowerShell):**
```powershell
venv\Scripts\Activate.ps1
```

### Verify Activation

```bash
which python
# Expected output on Linux/macOS:
# /path/to/security-auditor/venv/bin/python
```

> ✅ **Expected result:** Your terminal prompt should show `(venv)` at the beginning, indicating the virtual environment is active.

---

## 3.3 Step 3: Install Dependencies

### Install Python Packages

```bash
# Upgrade pip to the latest version
pip install --upgrade pip

# Install all required packages
pip install -r requirements.txt
```

**Typical installation time:** 2-5 minutes depending on your internet connection and system performance.

> ⚠️ **GPU Acceleration (Optional):** If you have an NVIDIA GPU with CUDA installed, install llama-cpp-python with GPU support BEFORE running `pip install -r requirements.txt`:
>
> ```bash
> CMAKE_ARGS="-DLLAMA_CUDA=on" pip install --no-cache-dir llama-cpp-python
> ```
>
> For AMD ROCm GPUs:
> ```bash
> CMAKE_ARGS="-DLLAMA_HIPBLAS=on" pip install --no-cache-dir llama-cpp-python
> ```

### Install Playwright Browsers

Playwright provides the headless browser engine used for JavaScript-rendered page crawling:

```bash
playwright install chromium --with-deps
```

> ⚠️ **Note:** This command may require `sudo` on Linux to install system dependencies. If it fails, run:
>
> ```bash
> sudo playwright install chromium --with-deps
> ```
>
> Or install the dependencies manually:
> ```bash
> sudo apt-get install -y libnss3 libnspr4 libatk1.0-0 libatk-bridge2.0-0 \
>   libcups2 libdrm2 libdbus-1-3 libxkbcommon0 libxcomposite1 libxdamage1 \
>   libxrandr2 libgbm1 libpango-1.0-0 libcairo2 libasound2
> ```

### Verify Installation

```bash
python -c "import playwright; print('Playwright:', playwright.__version__)"
python -c "import llama_cpp; print('llama-cpp-python: OK')"
python -c "import neo4j; print('Neo4j driver:', neo4j.__version__)"
```

> ✅ **Expected result:** All three import statements should complete without errors and print version numbers.

---

## 3.4 Step 4: Download and Configure Local LLM Models

This step enables the local LLM-powered vulnerability analysis and patch generation features. Without it, the system uses heuristic fallback analysis.

### Create the Models Directory

```bash
mkdir -p models
```

### Recommended Models

Choose a model based on your available hardware:

| Model | Size | RAM Req. | VRAM Req. | Download Size | Best For |
|-------|------|----------|-----------|---------------|----------|
| **Mistral 7B Instruct v0.2** | 7B | 8 GB | 6 GB | ~4.1 GB | Fast classification & scanning |
| **CodeLlama 13B Instruct** | 13B | 16 GB | 10 GB | ~7.4 GB | Detailed analysis & patching |
| **CodeLlama 70B Instruct** | 70B | 48 GB | 24 GB | ~38 GB | Deep analysis & complex fixes |

### Download a Model

> ⚠️ **NOTE:** Model files are large. Download times vary based on your internet connection. For a 7B (4.1 GB) model at 100 Mbps: ~6 minutes.

**Option A: Mistral 7B (Recommended for most users)**
```bash
wget -O models/model.gguf \
  https://huggingface.co/TheBloke/Mistral-7B-Instruct-v0.2-GGUF/resolve/main/mistral-7b-instruct-v0.2.Q4_K_M.gguf
```

**Option B: CodeLlama 13B (Better for code generation)**
```bash
wget -O models/model.gguf \
  https://huggingface.co/TheBloke/CodeLlama-13B-Instruct-GGUF/resolve/main/codellama-13b-instruct.Q4_K_M.gguf
```

**Option C: Download via Hugging Face CLI**
```bash
pip install huggingface-hub
huggingface-cli download TheBloke/Mistral-7B-Instruct-v0.2-GGUF \
  mistral-7b-instruct-v0.2.Q4_K_M.gguf \
  --local-dir models --local-dir-use-symlinks False
```

### Verify the Download

```bash
ls -lh models/model.gguf
# Expected: -rw-r--r-- 1 user user 4.1G Jul 20 12:00 models/model.gguf
```

> ✅ **Expected result:** The file exists and its size matches the expected download size (approximately 4.1 GB for 7B Q4_K_M).

---

## 3.5 Step 5: Configure Neo4j Graph Database

Neo4j stores the service topology, vulnerability findings, attack paths, and patch data in a graph structure.

### Option A: Docker (Recommended — 2 minutes)

This is the simplest and most reliable method:

```bash
# Start Neo4j in the background
docker compose up -d neo4j

# Verify it's running
docker compose ps

# Check the logs
docker compose logs neo4j --tail 20
```

> ✅ **Expected result:** `docker compose ps` shows neo4j with status "Up (healthy)" and the logs show "Started."

### Option B: Native Installation (Linux)

For production environments where Docker is not desired:

```bash
# Add Neo4j repository
wget -O - https://debian.neo4j.com/neotechnology.gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/neo4j.gpg
echo "deb [signed-by=/usr/share/keyrings/neo4j.gpg] https://debian.neo4j.com stable 5" | sudo tee /etc/apt/sources.list.d/neo4j.list

# Install Neo4j
sudo apt-get update
sudo apt-get install -y neo4j

# Start Neo4j
sudo systemctl enable neo4j
sudo systemctl start neo4j

# Set initial password
sudo neo4j-admin dbms set-initial-password your-secure-password
```

### Verify Neo4j Connectivity

```bash
# Using cypher-shell (if installed)
cypher-shell -u neo4j -p your-password "RETURN 'Neo4j is running!' AS message"

# Or via Python
python -c "
from neo4j import GraphDatabase
driver = GraphDatabase.driver('bolt://localhost:7687', auth=('neo4j', 'your-password'))
driver.verify_connectivity()
print('✅ Neo4j connection verified!')
driver.close()
"
```

> ✅ **Expected result:** Both commands should confirm that Neo4j is running and accessible.

---

## 3.6 Step 6: Configure the Application

### Create Local Configuration

```bash
cp config/default.yaml config/local.yaml
```

### Edit Essential Settings

Open `config/local.yaml` and update the following critical values:

```yaml
# ─── Database Configuration ─────────────────────────────────────
database:
  connection:
    uri: "bolt://localhost:7687"       # Neo4j connection URI
    user: "neo4j"                      # Neo4j username
    password: "your-secure-password"   # ⚠️ CHANGE THIS
    database: "neo4j"

# ─── Model Configuration ────────────────────────────────────────
llm:
  model_profile: "balanced"            # Options: fast, balanced, thorough
  default_model: "auto"                # Auto-detect or specify path
```

### Set Up Environment Variables (Alternative to Editing YAML)

Create a `.env` file in the project root:

```bash
cat > .env << 'EOF'
# ─── Neo4j Database ────────────────────────────────────────────
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=your-secure-password

# ─── Local LLM Model ───────────────────────────────────────────
MODEL_PATH=models/model.gguf

# ─── Application Settings ──────────────────────────────────────
LOG_LEVEL=INFO
MAX_CONCURRENT_TASKS=4
EOF
```

> ⚠️ **SECURITY:** Change the default Neo4j password immediately. A data breach could expose your vulnerability findings.

---

## 3.7 Step 7: Run Initial Setup

Make the scripts executable and run the automated setup:

```bash
# Make all scripts executable
chmod +x scripts/*.sh

# Run the automated setup
./scripts/setup.sh
```

The setup script will:
1. ✅ Verify all prerequisites are installed
2. ✅ Create the Python virtual environment
3. ✅ Install all dependencies
4. ✅ Create required directories (`models/`, `reports/`, `logs/`)
5. ✅ Create a `.env` file from template (if not exists)
6. ✅ Attempt to start Neo4j via Docker Compose
7. ✅ Display next steps

### Manual Verification

If the setup script completes successfully, perform these manual checks:

```bash
# Verify virtual environment is active
which python | grep venv

# Verify required directories exist
ls -d models/ reports/ logs/

# Verify configuration exists
ls -la config/local.yaml

# Verify scripts are executable
ls -la scripts/
```

> ✅ **Expected result:** All checks pass. The virtual environment is active, all directories exist, configuration is present, and scripts are executable.

---

\newpage

# 4. Configuration Guide

## 4.1 Configuration File Structure

The system uses a layered configuration approach:

```
1. Built-in defaults  →  config/default.yaml
2. User overrides     →  config/local.yaml
3. Environment vars   →  SA_* (e.g., SA_DATABASE__PASSWORD)
4. CLI arguments      →  --target, --profile, etc.
```

**Priority order:** CLI args > Environment vars > local.yaml > default.yaml

---

## 4.2 Core Configuration Sections

### Target Configuration

```yaml
target:
  # List of target microservice URLs
  endpoints:
    - "http://localhost:3000"
    - "http://api-gateway:8080"

  # Docker-based service discovery
  docker_discovery:
    enabled: false
    compose_files:
      - "docker-compose.yml"
      - "docker-compose.yaml"

  # Authentication for protected services
  auth:
    enabled: false
    auth_type: "bearer"       # bearer, basic, cookie, oauth2
    credentials:
      bearer_token: ""
      basic_username: ""
      basic_password: ""
```

### Crawler Settings

```yaml
crawler:
  max_depth: 3                 # How deep to follow links
  max_pages_per_host: 100      # Limit pages per target
  concurrent_crawlers: 2       # Parallel crawlers
  request_timeout: 10          # Seconds before timeout
  respect_robots_txt: true     # Always respect robots.txt
  rate_limit:
    enabled: true
    requests_per_second: 5     # Polite crawling rate
  js_rendering:
    enabled: true              # Enable for SPA crawling
    headless: true
```

### Scanner Settings

```yaml
scanner:
  non_destructive_only: true           # ⚠️ Read-only by default
  sandbox_destructive_tests: true      # Sandbox write operations
  auto_rollback: true
  max_payloads_per_test: 50
  false_positive_reduction:
    enabled: true
    min_confidence_threshold: 0.6
    require_multi_source_confirmation: true
```

### LLM Configuration

```yaml
llm:
  model_profile: "balanced"            # fast, balanced, thorough
  default_model: "auto"                # auto, 7b, 13b, 70b
  fallback_model: "7b"
  vulnerability_scoring:
    enabled: true
    include_cvss_vectors: true
  false_positive_filter:
    enabled: true
    confirmation_threshold: 0.7
```

### Patcher Settings

```yaml
patcher:
  enabled: true
  auto_generate_patches: true
  patch_languages:
    - "python"
    - "javascript"
    - "typescript"
    - "go"
  include_tests: true            # Generate test cases with patches
  pr_generation:
    enabled: true
    format: "detailed"           # minimal, standard, detailed
```

---

## 4.3 Scanning Profiles

The system ships with three pre-configured scanning profiles:

| Profile | Duration | Depth | Fuzzing | LLM Model | Use Case |
|---------|----------|-------|---------|-----------|----------|
| **quick** | 2-5 min | Level 1 | ❌ Disabled | 7B (fast) | CI/CD, smoke tests |
| **standard** | 10-20 min | Level 3 | ✅ Limited | 13B (balanced) | Regular audits, sprints |
| **thorough** | 30-60+ min | Level 5 | ✅ Full | 70B (thorough) | Compliance, deep audit |

Override the profile at runtime:

```bash
python -m src.main --target http://localhost:3000 --profile thorough
```

---

## 4.4 Security Hardening

### Change Default Credentials

```bash
# Neo4j password change
docker exec -it security-auditor-neo4j cypher-shell \
  "ALTER USER neo4j SET PASSWORD 'your-new-password'"

# Update config/local.yaml with the new password
```

### Enable TLS for Neo4j

1. Generate self-signed certificates (or use your CA):
```bash
mkdir -p ~/neo4j-certificates
openssl req -new -newkey rsa:4096 -days 365 -nodes -x509 \
  -keyout ~/neo4j-certificates/neo4j.key \
  -out ~/neo4j-certificates/neo4j.crt
```

2. Update `docker-compose.yml` with TLS volumes

### Restrict Network Access

```bash
# Allow only local application access to Neo4j
sudo ufw deny from any to any port 7687
sudo ufw allow from 127.0.0.1 to any port 7687

# Allow API access from your network (if using API mode)
sudo ufw allow from 10.0.0.0/8 to any port 8080
```

### Verify Air-Gapped Operation

```bash
# Monitor for any outbound connections during scan
sudo tcpdump -i any 'outbound and not port 53 and not port 123'

# Block all outbound except local network (for air-gap)
sudo iptables -A OUTPUT -d 10.0.0.0/8 -j ACCEPT
sudo iptables -A OUTPUT -d 127.0.0.0/8 -j ACCEPT
sudo iptables -A OUTPUT -j DROP
```

---

\newpage

# 5. Running Your First Audit

## 5.1 Setting Up a Test Target

For your first audit, use a deliberately vulnerable application to verify the system works correctly:

### OWASP Juice Shop (Recommended)

```bash
docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop
```

Wait 30 seconds for startup, then verify:
```bash
curl -s -o /dev/null -w "%{http_code}" http://localhost:3000
# Expected: 200
```

### Alternative Test Targets

| Application | Language | Port | Command |
|------------|----------|------|---------|
| **DVWA** | PHP | 8080 | `docker run -d -p 8080:80 vulnerables/web-dvwa` |
| **WebGoat** | Java | 8081 | `docker run -d -p 8081:8080 webgoat/goatandwolf` |
| **API Security Lab** | Node.js | 8082 | `docker run -d -p 8082:8080 API-security-lab` |

---

## 5.2 Running a Quick Scan

Start with the quickest scan to verify the pipeline works end-to-end:

```bash
python -m src.main --target http://localhost:3000 --profile quick --output table
```

**Expected output (example):**

```
┌─────────────────────────────────────────────────────────────┐
│                     Audit Summary                            │
│  Target: http://localhost:3000                              │
│  Profile: quick                                             │
│  Status: completed                                          │
│  Vulnerabilities: 8 (C: 1, H: 2, M: 3, L: 2)               │
│  Duration: 17.3 seconds                                     │
└─────────────────────────────────────────────────────────────┘

┌──────────┬───────┐
│ Severity │ Count │
├──────────┼───────┤
│ Critical │   1   │
│ High     │   2   │
│ Medium   │   3   │
│ Low      │   2   │
└──────────┴───────┘
```

> ✅ **Expected result:** The scan completes with findings. Even if no vulnerabilities are found, the pipeline has been verified.

---

## 5.3 Running a Standard Scan

After the quick scan succeeds, run the more comprehensive standard scan:

```bash
python -m src.main --target http://localhost:3000 --output table
```

> ⏱️ **Estimated time:** 10–20 minutes depending on the target complexity.
>
> The scanner will:
> - Crawl and render pages with JavaScript (Phase 1)
> - Execute all OWASP Top 10 test modules (Phase 2)
> - Apply LLM analysis and risk assessment (Phase 3)
> - Generate patches for found vulnerabilities (Phase 4)

---

## 5.4 Interpreting Results

### Severity Levels and Response Times

| Severity | CVSS Score | Response SLA | Action Required |
|----------|-----------|-------------|-----------------|
| **Critical** | 9.0–10.0 | Within 24 hours | Immediate remediation required |
| **High** | 7.0–8.9 | Within sprint | Schedule as top priority |
| **Medium** | 4.0–6.9 | Next sprint | Plan remediation |
| **Low** | 0.1–3.9 | Within quarter | Track in backlog |
| **Info** | 0.0 | Informational | No action needed |

### Finding Structure

Each finding contains:

```
Finding: VULN-A1B2C3D4
├── Title: SQL Injection in Login Endpoint
├── Severity: CRITICAL (CVSS: 9.8)
├── OWASP: A03:2021 - Injection
├── CWE: CWE-89
├── Location: POST /api/login (parameter: username)
├── Confidence: 0.95
├── Description:
│   The login endpoint accepts unsanitized input
│   allowing SQL injection attacks...
├── Proof of Concept:
│   ' OR '1'='1 -- caused 500 error with SQL syntax
├── Remediation:
│   Use parameterized queries with prepared statements...
└── Generated Patch: patch-a1b2c3d4 (python)
    └── Status: generated
```

---

## 5.5 Generating Reports

### JSON Output (Machine-Readable)

```bash
python -m src.main --target http://localhost:3000 --output json > audit-report-$(date +%Y%m%d).json
```

Use this format for:
- CI/CD pipeline integration
- Automated ticket creation
- Custom dashboard ingestion

### Markdown Output (Human-Readable)

```bash
python -m src.main --target http://localhost:3000 --output markdown > audit-report-$(date +%Y%m%d).md
```

Use this format for:
- Sharing with team members
- Attaching to issue tracking systems
- Documentation and compliance records

### Console Table Output

```bash
python -m src.main --target http://localhost:3000 --output table
```

Use this format for:
- Real-time monitoring during development
- Quick status checks
- Interactive debugging

---

\newpage

# 6. Advanced Usage

## 6.1 Custom Scanning Profiles

Create custom profiles by adding to `config/scanning_profiles.yaml`:

```yaml
profiles:
  my-api-profile:
    description: "Quick scan focused on API security"
    target_audit_time: "5-8 minutes"

    crawler:
      max_depth: 1
      js_rendering:
        enabled: false
      endpoint_discovery:
        enabled: true
        common_api_paths:
          - "/api"
          - "/v1"
          - "/graphql"

    scanner:
      non_destructive_only: true
      fuzzing:
        enabled: true
        max_fuzz_iterations: 200

    owasp:
      a01_broken_access_control:
        enabled: true
      a03_injection:
        enabled: true
        test_types:
          sql: true
          nosql: true
      a07_authentication_failures:
        enabled: true

    llm:
      model_profile: "fast"

    patcher:
      enabled: false
```

Run your custom profile:
```bash
python -m src.main --target http://localhost:3000 --profile my-api-profile
```

---

## 6.2 CI/CD Integration

### GitHub Actions

Create `.github/workflows/security-audit.yml`:

```yaml
name: Security Audit

on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main]

jobs:
  audit:
    runs-on: ubuntu-latest
    services:
      neo4j:
        image: neo4j:5-community
        env:
          NEO4J_AUTH: neo4j/test-password
        ports:
          - 7687:7687

    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'

      - name: Install dependencies
        run: |
          python -m venv venv
          source venv/bin/activate
          pip install -r requirements.txt
          playwright install chromium

      - name: Run security audit
        run: |
          source venv/bin/activate
          python -m src.main --target http://localhost:3000 \
            --profile quick --output json > audit-report.json

      - name: Upload report
        uses: actions/upload-artifact@v4
        with:
          name: security-audit-report
          path: audit-report.json
```

### GitLab CI

Create `.gitlab-ci.yml`:

```yaml
stages:
  - security-audit

security-audit:
  stage: security-audit
  image: python:3.11
  services:
    - name: neo4j:5-community
      alias: neo4j
  script:
    - pip install -r requirements.txt
    - playwright install chromium --with-deps
    - python -m src.main --target $TARGET_URL --profile quick --output json
  artifacts:
    paths:
      - reports/
    expire_in: 30 days
```

---

## 6.3 API Server Mode

For programmatic access, start the REST API server:

```bash
# Start the server
python -m src.main --api --port 8080

# Or via Docker
docker compose up -d auditor-api
```

### API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | API info and available endpoints |
| `POST` | `/audit` | Start a new audit |
| `GET` | `/audit/{id}` | Get audit results |
| `GET` | `/audits` | List all audits |
| `GET` | `/health` | Health check |

### Example API Usage

```bash
# Start an audit
curl -X POST http://localhost:8080/audit \
  -H "Content-Type: application/json" \
  -d '{
    "target": "http://localhost:3000",
    "profile": "standard"
  }'

# Response:
# {"workflow_id": "audit-20240720120000", "status": "running", "target": "..."}

# Check results
curl http://localhost:8080/audit/audit-20240720120000
```

> 💡 **Tip:** When running in API mode, access the interactive Swagger documentation at `http://localhost:8080/docs`.

---

## 6.4 Docker Deployment

### One-Off Audit

```bash
docker compose run --rm auditor \
  --target http://host.docker.internal:3000
```

### Persistent API Server

```bash
docker compose up -d auditor-api
```

### Full Stack with Monitoring

```bash
docker compose \
  --profile with-cache \
  --profile with-monitoring \
  up -d
```

---

\newpage

# 7. Maintenance

## 7.1 Updating Models

Models can be updated as newer, better-performing versions become available:

```bash
# Download a new model
wget -O models/new-model.gguf <model-download-url>

# Update the configuration
# Edit config/local.yaml to point to the new model:
# llm:
#   default_model: "models/new-model.gguf"

# Or update the symlink
ln -sf models/new-model.gguf models/model.gguf
```

**Recommended update cadence:** Check for model updates monthly. New quantization techniques (e.g., IQ4_XS) can offer better performance at the same size.

---

## 7.2 Database Maintenance

### Backup Neo4j

```bash
# Create backup
docker exec security-auditor-neo4j neo4j-admin database dump neo4j \
  --to-path=/backups/neo4j-$(date +%Y%m%d).dump

# Copy backup from container
docker cp \
  security-auditor-neo4j:/backups/neo4j-$(date +%Y%m%d).dump ./
```

### Scheduled Backups (Cron)

```bash
# Add to crontab (runs daily at 2 AM)
0 2 * * * /opt/security-auditor/scripts/backup-db.sh
```

### Database Cleanup

```bash
# Remove old findings (older than 90 days)
docker exec security-auditor-neo4j cypher-shell \
  "MATCH (v:Vulnerability) WHERE v.discovered_at < datetime() - duration('P90D') DETACH DELETE v"
```

---

## 7.3 Log Management

### Log Rotation Configuration

```bash
sudo tee /etc/logrotate.d/security-auditor << 'LOGEOF'
/opt/security-auditor/logs/*.log {
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    create 640 auditor auditor
}
LOGEOF
```

### Log Level Adjustment

Temporarily increase log level for debugging:

```bash
SA_LOG_LEVEL=DEBUG python -m src.main --target http://localhost:3000 --profile quick
```

---

## 7.4 Regular Maintenance Tasks

| Task | Frequency | Command |
|------|-----------|---------|
| Update Python packages | Monthly | `pip install --upgrade -r requirements.txt` |
| Update models | Quarterly | See Section 7.1 |
| Database backup | Daily | See Section 7.2 |
| Log cleanup | Automatic | See Section 7.3 |
| Dependency audit | Monthly | `pip-audit` |
| Full system test | Weekly | Run standard scan against test target |

---

\newpage

# 8. Troubleshooting

## 8.1 Common Issues and Solutions

### Installation Issues

| Symptom | Likely Cause | Resolution |
|---------|-------------|------------|
| `ModuleNotFoundError: No module named 'llama_cpp'` | llama-cpp-python not installed | `pip install -r requirements.txt` |
| `playwright: command not found` | Playwright not installed | `pip install playwright && playwright install chromium` |
| `ERROR: Could not build wheels for llama-cpp-python` | Missing build dependencies | `sudo apt-get install build-essential cmake` |
| `Python 3.10 or later is required` | Wrong Python version | Install Python 3.11+: `sudo apt-get install python3.11 python3.11-venv` |

### Neo4j Issues

| Symptom | Likely Cause | Resolution |
|---------|-------------|------------|
| `Neo4j connection refused` | Neo4j not running | `docker compose up -d neo4j` |
| `AuthError: The client is unauthorized` | Wrong password | Check `.env` NEO4J_PASSWORD value |
| `ServiceUnavailable: Unable to connect` | Neo4j still starting | Wait 30s and retry; check `docker compose logs neo4j` |
| `ClientError: ... CONSTRAINT already exists` | Already initialized | Safe to ignore — constraints already exist |

### Model Issues

| Symptom | Likely Cause | Resolution |
|---------|-------------|------------|
| `Model file not found: models/model.gguf` | Model not downloaded | See Section 3.4 |
| `MemoryError: Unable to allocate...` | Model too large for RAM | Use a smaller model (7B instead of 13B/70B) |
| `Error: GGUF header magic invalid` | Corrupted download | Re-download the model file |
| Slower than expected inference | CPU-only | Enable GPU offloading (see Section 2.2) |

### Runtime Issues

| Symptom | Likely Cause | Resolution |
|---------|-------------|------------|
| Scan completes with 0 findings | Target too small | Increase `crawler.max_depth` in config |
| Playwright timeout errors | Target unreachable | Verify target URL and network connectivity |
| `ERROR: Maximum concurrent tasks reached` | Too many parallel scans | Reduce `MAX_CONCURRENT_TASKS` in config |
| Report generation hangs | Memory pressure | Use smaller model or reduce scan scope |
| `docker: command not found` | Docker not installed | Install Docker: `sudo apt-get install docker.io` |

---

## 8.2 Debug Mode

Enable detailed logging for troubleshooting:

```bash
# Option 1: Environment variable
SA_LOG_LEVEL=DEBUG python -m src.main --target http://localhost:3000

# Option 2: Verbose flag
python -m src.main --target http://localhost:3000 --verbose
```

---

## 8.3 Getting Help

```bash
# Built-in help
python -m src.main --help

# Check version
python -m src.main --version

# Verify configuration
python -c "
from src.utils.config_loader import ConfigLoader
config = ConfigLoader()
config.load_default('config/default.yaml')
config.load_file('config/local.yaml')
print('Config loaded successfully')
print('Neo4j URI:', config.get('database.connection.uri'))
print('Model path:', config.get('llm.default_model'))
"
```

---

\newpage

# 9. Frequently Asked Questions

## General

**Q: Does this tool require internet access?**  
A: **No.** All processing is local. No external API calls are made. The system is designed for air-gapped operation.

**Q: Can this damage my services?**  
A: **By default, no.** All tests are read-only and non-destructive. Destructive tests require explicit opt-in and are sandboxed with automatic rollback.

**Q: Is this safe to run against production?**  
A: With `non_destructive_only: true` (the default setting), yes. However, we always recommend testing in a staging environment first.

**Q: What happens to the data collected?**  
A: Everything stays **completely local**. Findings are stored in your local Neo4j instance and the file system. No data leaves your infrastructure.

## Model & Performance

**Q: What LLM model should I use?**  
A: Start with Mistral 7B Q4_K_M (works on 16 GB RAM). Upgrade to CodeLlama 13B if you have 32+ GB RAM for better analysis quality.

**Q: How long does a scan take?**  
A: Quick: 2–5 min/endpoint | Standard: 10–20 min/endpoint | Thorough: 30–60+ min/endpoint

**Q: Can I use this without a GPU?**  
A: **Yes.** CPU-only inference is fully supported. Performance will be slower, but all features work.

## Integration

**Q: Can I integrate this with my CI/CD pipeline?**  
A: Yes. Use JSON output format and the REST API for programmatic integration. See Section 6.2 for examples.

**Q: Does it support GraphQL endpoints?**  
A: Yes. The scanner detects and tests GraphQL endpoints via introspection and common query patterns.

**Q: Can I scan multiple services at once?**  
A: Yes. Define multiple targets in `config/local.yaml` under `target.endpoints` or use the `--target` flag multiple times.

## Technical

**Q: Which programming languages are supported for patch generation?**  
A: Python, JavaScript, TypeScript, Go, Java, and Rust templates are included. LLM-based patching extends support to any language the model knows.

**Q: Can I add custom vulnerability tests?**  
A: Yes. Register custom payloads via `PayloadGenerator.register_custom_payload()` or load them from a JSON file.

**Q: How do I update the system?**  
A: Pull the latest code, update dependencies (`pip install -r requirements.txt`), and update your LLM model as needed.

---

\newpage

# 10. Appendices

## Appendix A: Glossary

| Term | Definition |
|------|------------|
| **CVE** | Common Vulnerabilities and Exposures — a dictionary of publicly known security vulnerabilities |
| **CVSS** | Common Vulnerability Scoring System — a standardized framework for rating vulnerability severity (0-10) |
| **CWE** | Common Weakness Enumeration — a list of common software and hardware weakness types |
| **DAST** | Dynamic Application Security Testing — testing running applications from the outside |
| **GGUF** | GPT-Generated Unified Format — a file format for quantized LLM model storage |
| **LLM** | Large Language Model — AI model used for text analysis and generation |
| **OWASP** | Open Web Application Security Project — a nonprofit foundation for web security |
| **RCE** | Remote Code Execution — a vulnerability allowing arbitrary code execution |
| **SSRF** | Server-Side Request Forgery — forcing a server to make requests to internal resources |
| **XSS** | Cross-Site Scripting — injecting malicious scripts into web pages |
| **NoSQL** | Non-relational database (MongoDB, CouchDB) — with different injection characteristics |
| **SSTI** | Server-Side Template Injection — injecting code into template engines |
| **PoC** | Proof of Concept — evidence demonstrating a vulnerability is exploitable |
| **FP** | False Positive — an alert that incorrectly identifies a vulnerability |

---

## Appendix B: Compliance Mapping

| Standard | How the Appliance Supports It |
|----------|------------------------------|
| **GDPR** | All processing is local; no data crosses your network boundary. Findings are encrypted at rest by default. |
| **HIPAA** | Operates in air-gapped mode. All findings stored encrypted. No PHI leaves the appliance. |
| **PCI-DSS** | Supports requirement 6.6 (code review), 11.3 (penetration testing), and 10.x (logging/monitoring). |
| **SOC 2** | Generates audit trails for all scanning activities with timestamps and agent attribution. |
| **ISO 27001** | Supports A.12.6 (technical vulnerability management), A.14.2 (security in development). |
| **NIST 800-53** | Maps to RA-5 (vulnerability scanning), SI-2 (flaw remediation), AU-3 (audit logging). |

---

## Appendix C: References & Further Reading

1. **OWASP Top 10 (2021)** — [https://owasp.org/Top10/](https://owasp.org/Top10/)
2. **CVSS v3.1 Specification** — [https://www.first.org/cvss/v3-1/](https://www.first.org/cvss/v3-1/)
3. **CWE List** — [https://cwe.mitre.org/](https://cwe.mitre.org/)
4. **Llama.cpp Documentation** — [https://github.com/ggerganov/llama.cpp](https://github.com/ggerganov/llama.cpp)
5. **Neo4j Cypher Manual** — [https://neo4j.com/docs/cypher-manual/current/](https://neo4j.com/docs/cypher-manual/current/)
6. **Playwright Documentation** — [https://playwright.dev/docs/intro](https://playwright.dev/docs/intro)
7. **OWASP Juice Shop** — [https://owasp.org/www-project-juice-shop/](https://owasp.org/www-project-juice-shop/)
8. **Sentence-Transformers** — [https://www.sbert.net/](https://www.sbert.net/)

---

## Appendix D: Test Targets

| Application | Language | Purpose | Command |
|------------|----------|---------|---------|
| **OWASP Juice Shop** | Node.js/TypeScript | Modern web app with OWASP Top 10 vulns | `docker run -d -p 3000:3000 bkimminich/juice-shop` |
| **DVWA** | PHP | Classic vulnerable web app | `docker run -d -p 8080:80 vulnerables/web-dvwa` |
| **WebGoat** | Java | OWASP's deliberately vulnerable app | `docker run -d -p 8081:8080 webgoat/goatandwolf` |
| **API Security Lab** | Node.js | API-specific vulnerabilities | `docker run -d -p 8082:8080 API-security-lab` |

---

## Appendix E: Performance Benchmarks

| Model | Hardware | Tokens/sec | Memory | Scan Speed |
|-------|----------|-----------|--------|------------|
| Mistral 7B Q4_K_M | CPU-only (8 cores) | ~15 | 6 GB RAM | Standard: 12 min |
| Mistral 7B Q4_K_M | NVIDIA RTX 3060 (12GB) | ~45 | 6 GB VRAM | Standard: 8 min |
| CodeLlama 13B Q4_K_M | CPU-only (16 cores) | ~8 | 12 GB RAM | Standard: 18 min |
| CodeLlama 13B Q4_K_M | NVIDIA RTX 4090 (24GB) | ~35 | 10 GB VRAM | Standard: 10 min |
| CodeLlama 70B Q5_K_M | 2× NVIDIA A100 (80GB) | ~25 | 48 GB VRAM | Thorough: 35 min |

*Benchmarks performed against OWASP Juice Shop with default settings. Actual performance varies by hardware and target complexity.*

---

## Appendix F: Quick Reference Card

```bash
# ─── Installation ─────────────────────────────────────────────
git clone <url>
cd security-auditor
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
playwright install chromium --with-deps
cp config/default.yaml config/local.yaml

# ─── Configuration ────────────────────────────────────────────
# Edit config/local.yaml to set:
# - database.connection.password
# - llm.default_model

# ─── Run Audit ────────────────────────────────────────────────
python -m src.main --target http://localhost:3000
python -m src.main --target http://localhost:3000 --profile thorough
python -m src.main --target http://localhost:3000 --output json > report.json

# ─── API Mode ─────────────────────────────────────────────────
python -m src.main --api --port 8080

# ─── Docker ───────────────────────────────────────────────────
docker compose up -d neo4j
docker compose run --rm auditor --target http://host.docker.internal:3000

# ─── Troubleshooting ──────────────────────────────────────────
SA_LOG_LEVEL=DEBUG python -m src.main --target http://localhost:3000
```

---

\vspace{3em}

> **End of Document**
>
> *Local-First Autonomous Security Auditing Appliance — Setup Guide v1.0*
>
> *For support, open an issue at: https://github.com/pavanvzm/Local-First-Autonomous-Security-Auditing-Appliance/issues*
