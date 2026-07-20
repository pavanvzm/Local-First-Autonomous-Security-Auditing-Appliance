# API Reference

## Overview

The Security Auditor provides both a CLI interface and an optional REST API (FastAPI). This document covers the REST API endpoints.

## FastAPI Server

Start the API server:
```bash
python -m src.main --api --port 8080
```

Access Swagger UI: `http://localhost:8080/docs`

## Endpoints

### POST /audit
Run a new security audit.

**Request Body:**
```json
{
  "target": "http://localhost:3000",
  "profile": "standard"
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `target` | string | (required) | Target URL to audit |
| `profile` | string | `standard` | Scanning profile: `quick`, `standard`, `thorough` |

**Response (202 Accepted):**
```json
{
  "workflow_id": "audit-20240720120000",
  "status": "running",
  "target": "http://localhost:3000"
}
```

### GET /audit/{workflow_id}
Get the results of a completed audit.

**Response (200 OK):**
```json
{
  "workflow_id": "audit-20240720120000",
  "target": "http://localhost:3000",
  "status": "completed",
  "profile": "standard",
  "duration_seconds": 45.2,
  "summary": {
    "total_vulnerabilities": 12,
    "critical_count": 1,
    "high_count": 3,
    "medium_count": 5,
    "low_count": 3,
    "services_scanned": 4,
    "endpoints_scanned": 47
  },
  "phases": {
    "crawl": {"name": "crawl", "status": "completed", "task_count": 1},
    "scan": {"name": "scan", "status": "completed", "task_count": 1},
    "analyze": {"name": "analyze", "status": "completed", "task_count": 1},
    "patch": {"name": "patch", "status": "completed", "task_count": 1}
  }
}
```

### GET /audits
List all audits performed since server start.

**Response (200 OK):**
```json
[
  {
    "workflow_id": "audit-20240720120000",
    "target": "http://localhost:3000",
    "status": "completed",
    "profile": "quick"
  }
]
```

### GET /health
Health check endpoint.

**Response (200 OK):**
```json
{
  "status": "healthy",
  "timestamp": "2024-07-20T12:00:00+00:00"
}
```

## CLI Interface

### Run Audit
```bash
python -m src.main --target http://localhost:3000
```

| Flag | Short | Description |
|------|-------|-------------|
| `--target` | `-t` | Target URL to audit (required) |
| `--profile` | `-p` | Scanning profile: `quick`, `standard`, `thorough` |
| `--output` | `-o` | Output format: `table`, `json`, `markdown` |
| `--api` | | Start in API server mode |
| `--port` | | API server port (default: 8080) |
| `--verbose` | `-v` | Enable verbose logging |

### Examples
```bash
# Quick scan
python -m src.main --target http://localhost:3000 --profile quick

# Thorough scan with JSON output
python -m src.main --target https://api.example.com --profile thorough --output json

# Start API server
python -m src.main --api --port 8080

# Scan with custom config
SA_CRAWLER__MAX_DEPTH=5 python -m src.main --target http://localhost:3000
```

## Python API

```python
from src.main import run_scan

# Run a scan programmatically
result = run_scan(target="http://localhost:3000", profile="standard")
print(result)
```
