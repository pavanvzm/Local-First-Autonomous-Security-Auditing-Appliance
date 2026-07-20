# User Manual

## Getting Started

The Security Auditor is a command-line tool that performs automated security assessments of your web services and microservices. This guide walks you through your first audit.

## Your First Audit

### 1. Target a Service

```bash
# Quick scan of a local development service
python -m src.main --target http://localhost:3000 --profile quick

# Standard scan (recommended for first use)
python -m src.main --target http://localhost:3000
```

### 2. Understanding the Output

After the audit completes, you'll see:

**Audit Summary Panel:**
```
┌─────────────────────────────────────────────┐
│              Audit Summary                   │
│  Target: http://localhost:3000              │
│  Profile: standard                          │
│  Status: completed                          │
│  Vulnerabilities: 12 (C: 1, H: 3, M: 5, L: 3) │
└─────────────────────────────────────────────┘
```

**Findings Table:**
```
┌──────────┬───────┐
│ Severity │ Count │
├──────────┼───────┤
│ Critical │   1   │
│ High     │   3   │
│ Medium   │   5   │
│ Low      │   3   │
└──────────┴───────┘
```

**Phase Status:**
```
┌──────────┬───────────┬───────┐
│ Phase    │ Status    │ Tasks │
├──────────┼───────────┼───────┤
│ Crawl    │ completed │   1   │
│ Scan     │ completed │   1   │
│ Analyze  │ completed │   1   │
│ Patch    │ completed │   1   │
└──────────┴───────────┴───────┘
```

## Scanning Profiles

### Quick Scan
- **Duration**: 2-5 minutes per endpoint
- **Scope**: Surface-level checks only
- **Use case**: CI/CD pipeline checks, quick health assessments
- **Tests**: OWASP A01, A02, A03 (SQL only), A05, A07, A10
- **Limitations**: No JS rendering, no fuzzing, fewer payloads

### Standard Scan (Default)
- **Duration**: 10-20 minutes per endpoint
- **Scope**: Comprehensive coverage
- **Use case**: Regular security audits, sprint reviews
- **Tests**: Full OWASP Top 10, limited fuzzing, LLM analysis
- **Features**: JS rendering, patch generation, risk assessment

### Thorough Scan
- **Duration**: 30-60+ minutes per endpoint
- **Scope**: Maximum depth
- **Use case**: Complete audits, compliance prep
- **Tests**: All OWASP modules, deep fuzzing, all injection types
- **Features**: Multiple browsers, destructive tests (sandboxed), full patch suite

## Understanding Findings

### Severity Levels

| Severity | CVSS Range | Response Time |
|----------|------------|---------------|
| **Critical** | 9.0-10.0 | Fix within 24 hours |
| **High** | 7.0-8.9 | Fix within this sprint |
| **Medium** | 4.0-6.9 | Schedule for next sprint |
| **Low** | 0.1-3.9 | Track in backlog |
| **Info** | 0.0 | No action required |

### Finding Structure

Each finding includes:
- **Title**: Brief vulnerability name
- **Description**: Detailed explanation
- **Severity**: Risk level
- **CVSS Score**: Standardized severity metric
- **OWASP Category**: Mapping to OWASP Top 10 (2021)
- **CWE ID**: Common Weakness Enumeration identifier
- **Affected Endpoint**: URL where discovered
- **Confidence**: Detection reliability (0.0-1.0)
- **Proof of Concept**: Evidence of the vulnerability
- **Remediation**: Suggested fix

### False Positive Management

Findings with confidence < 0.3 are automatically flagged for review. The system uses:
1. **Pattern Database**: Known false positive patterns
2. **Heuristic Rules**: Confidence, specificity, and context analysis
3. **Multi-Source Corroboration**: Cross-referencing findings
4. **LLM Analysis**: AI-powered contextual evaluation

## Working with Patches

### View Generated Patches
```bash
# Run audit with patch generation
python -m src.main --target http://localhost:3000 --profile standard --output json
```

Patches include:
- **Original Code**: The vulnerable implementation
- **Patched Code**: Security-hardened replacement
- **Diff**: Unified diff showing changes
- **Test Cases**: Validation tests for the fix
- **PR Description**: Formatted GitHub/GitLab PR description

### Apply Patches
1. Review the generated patch
2. Apply the diff to your codebase
3. Run the provided test cases
4. Commit and deploy after review

## Output Formats

### Table (Default)
Human-readable console output with colored severity indicators.

### JSON
Machine-parseable output for integration with other tools:
```bash
python -m src.main --target http://localhost:3000 --output json > results.json
```

### Markdown
Formatted markdown for documentation or issue tracking:
```bash
python -m src.main --target http://localhost:3000 --output markdown > results.md
```

## Configuration Reference

### Configuration File: `config/local.yaml`

Key sections to customize:

```yaml
target:
  endpoints: ["http://localhost:3000"]
  auth:
    enabled: true
    credentials:
      bearer_token: "your-token"

crawler:
  max_depth: 3
  concurrent_crawlers: 2

scanner:
  non_destructive_only: true

llm:
  model_profile: "balanced"

patcher:
  enabled: true
  include_tests: true
```

### Environment Variables

Override any config value via environment variables:
```bash
# Format: SA_SECTION__KEY=value
SA_SCANNER__NON_DESTRUCTIVE_ONLY=false
SA_CRAWLER__MAX_DEPTH=5
SA_LLM__MODEL_PROFILE=thorough
```

## API Mode

Start the API server for integration:
```bash
python -m src.main --api --port 8080
```

Then `curl http://localhost:8080/docs` for interactive Swagger documentation.

## Troubleshooting

### Common Issues

| Issue | Solution |
|-------|----------|
| Neo4j connection refused | Start Neo4j: `docker compose up -d neo4j` |
| Model file not found | Download GGUF model to `models/` directory |
| Playwright timed out | Verify target is reachable |
| No vulnerabilities found | Try the `thorough` profile |
| High memory usage | Use a smaller model or enable CPU offloading |

### Getting Help

```bash
python -m src.main --help
```

For detailed logs:
```bash
SA_LOG_LEVEL=DEBUG python -m src.main --target http://localhost:3000
```
