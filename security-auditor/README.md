# Local-First Autonomous Security Auditing Appliance

> **Air-gapped, privacy-compliant, autonomous security auditing for your microservices ecosystem.**

A complete, self-contained security appliance that crawls internal microservices, simulates red-team vulnerability discovery, validates findings, generates localized patches via a defensive coding agent, and produces ready-to-commit Git pull requests — all **without ever making an external network call**.

---

## Key Features

| Capability | Description |
|---|---|
| **🔍 Autonomous Topology Discovery** | Crawls Docker/Kubernetes configs, API docs, and service meshes to build a live dependency graph |
| **🧪 Non-Destructive Red-Team Simulation** | OWASP Top 10 + custom DAST engine — read-only by default, sandboxed destructive tests |
| **🧠 Local LLM-Powered Analysis** | Quantized Llama.cpp models (7B-70B) for vulnerability assessment, risk scoring, and patch generation |
| **🕸️ Graph-Based Attack Path Analysis** | Neo4j-backed service dependency mapping, access control vector analysis, and attack path identification |
| **🛡️ Defensive Coding Agent** | Auto-generates secure patches, test cases, and formatted Git PR descriptions |
| **🔌 Air-Gapped & Privacy-First** | Zero external dependencies — all models, databases, and processing run locally |
| **📊 Comprehensive Reporting** | Detailed vulnerability reports, fix suggestions, PR drafts, and topology visualizations |

---

## Technology Stack

| Component | Technology |
|---|---|
| **Language** | Python 3.10+ |
| **Local LLM** | Llama.cpp with GGUF quantization (Q4_K_M / Q5_K_M) |
| **Embedding Model** | all-MiniLM-L6-v2 via sentence-transformers |
| **Graph Database** | Neo4j (community edition) |
| **Web Crawling** | Playwright headless browser cluster + BeautifulSoup |
| **API Framework** | FastAPI (optional API mode) |
| **Containerization** | Docker & Docker Compose |
| **Task Queue** | Redis (optional, for distributed agents) |
| **Monitoring** | Prometheus + Grafana (optional) |

---

## System Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                    CLI / FastAPI Interface                     │
└───────────────────┬──────────────────────────────────────────┘
                    │
┌───────────────────▼──────────────────────────────────────────┐
│                    Orchestrator Layer                         │
│  ┌──────────────┐  ┌──────────────┐  ┌────────────────────┐  │
│  │ Agent Manager │  │ Workflow    │  │ Message Queue      │  │
│  │ (Lifecycle)   │  │ Engine      │  │ (Event Bus)        │  │
│  └──────┬───────┘  └──────┬───────┘  └────────────────────┘  │
└─────────┼──────────────────┼─────────────────────────────────┘
          │                  │
┌─────────▼──────────────────▼─────────────────────────────────┐
│                      Agent Pool                               │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────────┐ │
│  │ Crawler  │ │ Scanner  │ │ Analyzer │ │ Patcher          │ │
│  │ Agent    │ │ Agent    │ │ Agent    │ │ Agent            │ │
│  └────┬─────┘ └────┬─────┘ └────┬─────┘ └────────┬─────────┘ │
└───────┼────────────┼────────────┼─────────────────┼──────────┘
        │            │            │                 │
┌───────▼────────────▼────────────▼─────────────────▼──────────┐
│                    Shared Services                             │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────────┐ │
│  │  Neo4j   │ │  Local   │ │Embedding │ │  File System     │ │
│  │  GraphDB │ │  LLM     │ │Engine    │ │  (Reports/Cache) │ │
│  └──────────┘ └──────────┘ └──────────┘ └──────────────────┘ │
└──────────────────────────────────────────────────────────────┘
```

### Data Flow

1. **Scan Target Registration** → Target microservice endpoints registered in Neo4j
2. **Crawler Phase** → Playwright/BeautifulSoup crawls endpoints, discovers APIs, builds topology
3. **Scanner Phase** → DAST engine runs OWASP Top 10 test modules against discovered surfaces
4. **Analysis Phase** → Local LLM assesses findings, scores risk, filters false positives
5. **Patching Phase** → Defensive coding agent generates patches, tests, and PR descriptions
6. **Reporting Phase** → Aggregated results written to Neo4j + filesystem reports

---

## Prerequisites

| Requirement | Minimum | Recommended |
|---|---|---|
| **CPU** | 4 cores | 8+ cores |
| **RAM** | 16 GB | 32+ GB |
| **Storage** | 50 GB SSD | 100+ GB SSD |
| **GPU** | Optional | NVIDIA 8GB+ VRAM |
| **OS** | Linux, macOS, Windows WSL2 | Linux (Ubuntu 22.04+) |
| **Python** | 3.10 | 3.11+ |
| **Docker** | 24+ | Latest |
| **Neo4j** | 5.x Community | 5.x Enterprise |

---

## Quick Start (5-Minute Setup)

### 1. Clone & Enter

```bash
git clone <repository-url>
cd security-auditor
```

### 2. Set Up Environment

```bash
python -m venv venv
source venv/bin/activate   # Linux/macOS
# venv\Scripts\activate    # Windows
pip install -r requirements.txt
playwright install --with-deps
```

### 3. Start Neo4j

```bash
docker-compose up -d neo4j
```

### 4. Download a Local LLM Model

```bash
mkdir -p models
# Example: Download a Q4_K_M GGUF model from Hugging Face
# (See docs/models.md for recommended models)
```

### 5. Configure & Run

```bash
cp config/default.yaml config/local.yaml
# Edit config/local.yaml to point to your target services
./scripts/setup.sh
./scripts/run_audit.sh --target http://localhost:3000
```

---

## Configuration

All configuration is YAML-based and located in `config/`:

| File | Purpose |
|---|---|
| `default.yaml` | Core application configuration |
| `models.yaml` | LLM model selection and inference parameters |
| `scanning_profiles.yaml` | Pre-built audit profiles (quick, standard, thorough) |

### Environment Variables

| Variable | Default | Description |
|---|---|---|
| `NEO4J_URI` | `bolt://localhost:7687` | Neo4j connection URI |
| `NEO4J_USER` | `neo4j` | Neo4j username |
| `NEO4J_PASSWORD` | `changeme` | Neo4j password |
| `MODEL_PATH` | `models/model.gguf` | Path to GGUF model file |
| `LOG_LEVEL` | `INFO` | Logging verbosity |
| `MAX_CONCURRENT_TASKS` | `4` | Parallel agent execution limit |

---

## Usage Examples

### Quick Audit (Default Profile)

```bash
python -m src.main --target http://localhost:3000
```

### Custom Scan Profile

```bash
python -m src.main --target http://localhost:3000 --profile thorough
```

### Analyze a Specific Component

```bash
python -m src.main --target http://localhost:3000 --components auth,api,database
```

### Generate Patch Only

```bash
python -m src.main --target http://localhost:3000 --mode patch-only
```

### API Mode (FastAPI)

```bash
python -m src.main --api --port 8080
```

Then `curl http://localhost:8080/docs` for Swagger UI.

---

## Security Considerations

> **⚠️ WARNING:** This tool generates potentially destructive security tests. Always run in isolated/sandboxed environments first.

- **Read-Only by Default**: All scans operate in read-only mode unless explicitly configured otherwise
- **Sandboxed Destructive Tests**: Write operations are sandboxed with automatic rollback
- **No External Calls**: The system is designed for air-gapped operation; verify no outbound traffic
- **Audit Logging**: Every action is logged with timestamps and agent attribution
- **Data Encryption**: Sensitive findings are encrypted at rest
- **Safe Defaults**: All configurations default to the most secure option

---

## Troubleshooting

| Symptom | Likely Cause | Solution |
|---|---|---|
| `Neo4j connection refused` | Neo4j not running | `docker-compose up -d neo4j` |
| `Model file not found` | LLM model not downloaded | See docs/models.md for download links |
| `Playwright timed out` | Target unreachable | Verify target URL and network connectivity |
| `GPU not utilized` | llama-cpp-python installed without CUDA | Reinstall: `CMAKE_ARGS="-DLLAMA_CUDA=on" pip install llama-cpp-python` |
| `MemoryError` | Model too large for available RAM | Use a smaller quantized model or enable offloading |

---

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Format code (`black src/ tests/`)
4. Lint (`flake8 src/ tests/`)
5. Type-check (`mypy src/`)
6. Test (`pytest`)
7. Commit and push
8. Open a Pull Request

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

## Project Status

**Alpha** — Active development. Breaking changes may occur. Not yet recommended for production environments without thorough testing.

---

## Contact & Support

- **Issues**: [GitHub Issues](https://github.com/pavanvzm/Local-First-Autonomous-Security-Auditing-Appliance/issues)
- **Discussions**: [GitHub Discussions](https://github.com/pavanvzm/Local-First-Autonomous-Security-Auditing-Appliance/discussions)

---

*Built for security engineers who value privacy, autonomy, and local-first architecture.*
