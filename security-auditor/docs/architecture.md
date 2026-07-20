# System Architecture

## Overview

The Local-First Autonomous Security Auditing Appliance is built as a modular, event-driven system of specialized agents that communicate through a shared message bus. The architecture emphasizes air-gapped operation, local-first data processing, and composable security analysis pipelines.

## Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────────┐
│                        CLI / FastAPI Interface                       │
└────────────────────────────┬────────────────────────────────────────┘
                             │
┌────────────────────────────▼────────────────────────────────────────┐
│                      Orchestrator Layer                              │
│  ┌────────────────────┐  ┌────────────────────┐  ┌───────────────┐  │
│  │   Agent Manager    │  │   Workflow Engine   │  │   Event Bus   │  │
│  │  - Lifecycle mgmt  │  │  - Phase pipeline   │  │  - Pub/Sub    │  │
│  │  - Task scheduling │  │  - Profile builder  │  │  - Async comm │  │
│  │  - Error recovery  │  │  - Result agg.      │  │  - Tracing    │  │
│  └────────┬───────────┘  └──────────┬─────────┘  └───────┬───────┘  │
└───────────┼─────────────────────────┼─────────────────────┼─────────┘
            │                         │                     │
┌───────────▼─────────────────────────▼─────────────────────▼─────────┐
│                          Agent Pool                                  │
│                                                                      │
│  ┌────────────────┐ ┌────────────────┐ ┌──────────────┐ ┌─────────┐ │
│  │  Crawler Agent │ │  Scanner Agent │ │ Analyzer    │ │ Patcher │ │
│  │  - Web crawl   │ │  - OWASP tests │ │ Agent       │ │ Agent   │ │
│  │  - API discov. │ │  - Fuzzing     │ │  - LLM anal. │ │  - Code │ │
│  │  - Topology    │ │  - Payload gen │ │  - Risk asmt │ │  fixing │ │
│  └───────┬────────┘ └───────┬────────┘ └──────┬───────┘ └────┬────┘ │
└──────────┼──────────────────┼──────────────────┼──────────────┼──────┘
           │                  │                  │              │
┌──────────▼──────────────────▼──────────────────▼──────────────▼──────┐
│                          Shared Services                             │
│                                                                      │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌────────────┐  │
│  │    Neo4j     │ │  Local LLM   │ │  Embedding   │ │  File      │  │
│  │  GraphDB     │ │  (llama.cpp) │ │  Engine      │ │  System    │  │
│  │              │ │              │ │              │ │  (cache)   │  │
│  └──────────────┘ └──────────────┘ └──────────────┘ └────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

## Component Descriptions

### 1. Interface Layer

**CLI Interface** (`src/main.py`)
- Built with Typer for command-line interaction
- Supports target specification, profile selection, output formatting
- Direct invocation: `python -m src.main --target <url>`

**FastAPI Server** (`src/main.py`)
- Optional REST API for programmatic access
- Swagger UI at `/docs` when running
- Manages async audit workflows via HTTP endpoints

### 2. Orchestrator Layer

**Agent Manager** (`src/orchestrator/agent_manager.py`)
- Registers and manages agent lifecycle
- Maintains task queues with priority and dependency resolution
- Thread pool for concurrent execution
- Event bus for inter-agent communication
- Error handling and automatic retry logic

**Workflow Engine** (`src/orchestrator/workflow_engine.py`)
- Defines audit pipelines as ordered phases
- Supports multiple scanning profiles (quick, standard, thorough)
- Manages phase transitions and status tracking
- Aggregates results across all phases

### 3. Agent Pool

**Crawler Agent** (`src/crawler/`)
- **WebCrawler**: Playwright/BeautifulSoup-based crawling with JS rendering
- **APIDiscoverer**: Discovers REST, GraphQL, and gRPC endpoints
- **TopologyBuilder**: Constructs service dependency graphs from crawl results

**Scanner Agent** (`src/scanner/`)
- **VulnerabilityScanner**: Coordinates all scanning activities
- **OWASPTests**: Implements OWASP Top 10 detection modules
- **FuzzingEngine**: Intelligent payload fuzzing with multiple strategies
- **PayloadGenerator**: Generates test payloads for various vulnerability types

**Analyzer Agent** (`src/analyzer/`)
- **LLMAnalyzer**: Uses local LLM for vulnerability classification and CVSS scoring
- **RiskAssessor**: Prioritizes findings based on exploitability and business impact
- **FalsePositiveFilter**: Reduces noise through multi-source corroboration

**Patcher Agent** (`src/patcher/`)
- **CodeFixer**: Generates secure code patches using templates and LLM
- **PRGenerator**: Creates formatted pull request descriptions
- **TestCreator**: Generates test cases to validate security fixes

### 4. Shared Services

**Neo4j Graph Database** (`src/database/`)
- Stores service topology, endpoints, vulnerabilities, and patches
- Enables attack path analysis via Cypher queries
- Supports dependency mapping and access control analysis

**Local LLM** (`src/models/llm_loader.py`)
- Llama.cpp with GGUF quantization (Q4_K_M / Q5_K_M)
- Supports 7B, 13B, and 70B model sizes
- Automatic GPU/CPU hybrid inference
- Model switching based on task complexity

**Embedding Engine** (`src/models/embedding_engine.py`)
- sentence-transformers for semantic similarity
- Vulnerability clustering and deduplication
- Finding similarity search

### 5. Utility Layer (`src/utils/`)

- **Logger**: Structured JSON logging with component-level filtering
- **ConfigLoader**: Hierarchical YAML config with env var overrides
- **SecurityUtils**: Cryptographic operations, input sanitization, safe file ops

## Data Flow

```
User Input → Orchestrator → Crawler Agent → Scanner Agent → Analyzer → Patcher → Report
                   │             │               │              │          │
                   └─────────────┴───────────────┴──────────────┴──────────┘
                                        │
                                   Neo4j Database
```

### Phase 1: Crawl & Discover
1. Target URL registered in Neo4j
2. Playwright/BeautifulSoup crawls endpoints
3. JavaScript analysis discovers API calls
4. API documentation parsed (OpenAPI, GraphQL)
5. Topology graph built in Neo4j

### Phase 2: Scan & Test
1. OWASP Top 10 test modules executed
2. Fuzzing engine tests discovered parameters
3. Payloads generated and sent to endpoints
4. Responses analyzed for vulnerability indicators

### Phase 3: Analyze & Prioritize
1. LLM classifies and scores vulnerabilities
2. Risk assessment with CVSS environmental scoring
3. False positive filtering (pattern, heuristic, LLM)
4. Findings prioritized by risk level

### Phase 4: Patch & Report
1. Secure code patches generated
2. Test cases created for fix validation
3. PR descriptions formatted for Git
4. Comprehensive reports generated

## Security Design

- **Air-gapped**: No external API calls; all processing local
- **Least Privilege**: Read-only by default; sandboxed destructive tests
- **Encryption at Rest**: Sensitive findings encrypted with AES-GCM
- **Audit Logging**: Every action logged with agent attribution
- **Input Validation**: All user inputs sanitized to prevent injection
- **Secure Defaults**: Most restrictive configuration by default
