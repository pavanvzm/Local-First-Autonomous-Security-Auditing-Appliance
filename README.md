# 🔒 Local-First Autonomous Security Auditing Appliance

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **An air-gapped, privacy-first security auditing system that autonomously discovers, analyzes, and patches vulnerabilities in your microservices — all running entirely on local infrastructure.**

---

## 🚀 Overview

This appliance is a self-contained security auditing platform designed for air-gapped environments. It crawls internal microservices, builds a live network topology graph, launches non-destructive OWASP Top 10 vulnerability simulations, validates findings through a local LLM, and even generates secure code patches — without ever making an external API call.

### Key Capabilities

| Capability | Description |
|------------|-------------|
| **🔍 Autonomous Discovery** | Crawls microservices, maps API endpoints, builds Neo4j dependency graphs |
| **🛡️ Red-Team Simulations** | OWASP Top 10 testing with intelligent fuzzing and payload generation |
| **🧠 Local LLM Analysis** | Runs Llama.cpp GGUF models locally — zero external AI dependencies |
| **📊 Graph-Based Analytics** | Neo4j-powered attack path analysis and vulnerability correlation |
| **🩹 Auto-Patch Generation** | AI analyzes vulns and generates ready-to-submit code patches |
| **🔌 Git Integration** | Creates PR descriptions with fix details for easy code review |

---

## 📂 Project Structure

All source code, documentation, and configuration live under the **[`security-auditor/`](security-auditor/)** directory:

```
security-auditor/
├── README.md            # Full project documentation
├── src/                 # Python source modules
├── config/              # YAML configuration files
├── docs/                # Architecture, API, deployment guides
├── tests/               # Unit and integration tests
├── scripts/             # Setup and run scripts
├── docker-compose.yml   # Infrastructure services
└── Dockerfile           # Container build
```

---

## 📖 Documentation

| Document | Description |
|----------|-------------|
| **[📘 Full README](security-auditor/README.md)** | Complete project overview, features, stack, and architecture |
| **[📙 Setup Guide](security-auditor/docs/SETUP_GUIDE.md)** | Step-by-step installation guide (PDF-ready) |
| **[📗 Architecture](security-auditor/docs/architecture.md)** | System architecture deep-dive |
| **[📕 API Reference](security-auditor/docs/api_reference.md)** | Complete API documentation |
| **[📘 Deployment Guide](security-auditor/docs/deployment_guide.md)** | Production deployment instructions |
| **[📙 User Manual](security-auditor/docs/user_manual.md)** | End-user operational guide |

---

## ⚡ Quick Start

```bash
# 1. Navigate to the project
cd security-auditor

# 2. Set up environment
python -m venv venv
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt
playwright install chromium --with-deps

# 4. Start Neo4j (Docker)
docker-compose up -d neo4j

# 5. Run a security audit
python -m src.main --target http://localhost:3000
```

---

## 🧪 System Requirements

- **OS:** Linux (preferred), macOS, Windows (WSL2)
- **Python:** 3.10+
- **RAM:** 16 GB minimum (32 GB+ recommended for LLM inference)
- **Storage:** 50 GB+ free (for models and databases)
- **GPU:** Optional but recommended (NVIDIA with 8 GB+ VRAM)
- **Docker:** Required for Neo4j and optional services

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────┐
│                  Orchestrator Layer                   │
│  Agent Pool │ Workflow Engine │ Event Bus            │
├─────────────────────────────────────────────────────┤
│  Crawler    │  Scanner     │  Analyzer  │  Patcher   │
│  Agents     │  Agents      │  Agents    │  Agents    │
├─────────────────────────────────────────────────────┤
│  Local LLM  │  Neo4j Graph │  File System │ Config   │
│  (Llama.cpp)│  Database    │  Storage     │ Manager  │
└─────────────────────────────────────────────────────┘
```

---

## 🔐 Security Model

The appliance itself follows strict security principles:
- **Air-gapped by default** — no external network calls unless explicitly configured
- **All data stays local** — vulnerabilities, topology, and findings never leave your network
- **Non-destructive testing** — read-only operations by default with sandbox isolation
- **Encryption at rest** — sensitive findings stored with secure encryption

---

## 📝 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

---

## 🤝 Contributing

Contributions are welcome! Please see our [contributing guidelines](security-auditor/README.md#contributing) in the full documentation.
