"""Local-First Autonomous Security Auditing Appliance — Main Entry Point.

Provides CLI interface for running security audits with configurable
profiles, target endpoints, and output formats. Also supports a
FastAPI-based API mode for programmatic access.

Usage:
    # CLI mode
    python -m src.main --target http://localhost:3000
    python -m src.main --target http://localhost:3000 --profile thorough
    python -m src.main --target http://localhost:3000 --output json

    # API mode
    python -m src.main --api --port 8080
"""

import asyncio
import sys
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

from .utils.logger import Logger
from .utils.config_loader import ConfigLoader
from .orchestrator.agent_manager import AgentManager, AgentTask, AgentType
from .orchestrator.workflow_engine import WorkflowEngine, AuditResult

logger = Logger.get_logger("main")

try:
    import typer
    import rich
    from rich.console import Console
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.panel import Panel
    CLI_AVAILABLE = True
    console = Console()
except ImportError:
    CLI_AVAILABLE = False

try:
    import uvicorn
    API_AVAILABLE = True
except ImportError:
    API_AVAILABLE = False

app = typer.Typer() if CLI_AVAILABLE else None


def main_cli():
    """CLI entry point when run with python -m src.main."""
    if not CLI_AVAILABLE:
        print("Error: CLI dependencies not installed. Run: pip install typer rich")
        sys.exit(1)

    # Simple argument parsing for when typer doesn't work as module
    target = None
    profile = "standard"
    api_mode = False
    api_port = 8080
    output_format = "table"
    verbose = False

    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] in ("--target", "-t") and i + 1 < len(args):
            target = args[i + 1]
            i += 2
        elif args[i] in ("--profile", "-p") and i + 1 < len(args):
            profile = args[i + 1]
            i += 2
        elif args[i] == "--api":
            api_mode = True
            i += 1
        elif args[i] == "--port" and i + 1 < len(args):
            api_port = int(args[i + 1])
            i += 2
        elif args[i] in ("--output", "-o") and i + 1 < len(args):
            output_format = args[i + 1]
            i += 2
        elif args[i] in ("--verbose", "-v"):
            verbose = True
            i += 1
        else:
            print(f"Unknown argument: {args[i]}")
            i += 1

    if api_mode:
        run_api(port=api_port)
        return

    if not target:
        print_usage()
        return

    run_audit(target=target, profile=profile, output_format=output_format, verbose=verbose)


def print_usage():
    """Print usage information."""
    print("""
Security Auditor - Local-First Autonomous Security Auditing Appliance

Usage:
  python -m src.main --target <url>           Run an audit against a target
  python -m src.main --target <url> --profile thorough   Use thorough profile
  python -m src.main --api                    Start API server
  python -m src.main --help                   Show this help

Options:
  --target, -t     Target URL or endpoint to audit
  --profile, -p    Scanning profile (quick, standard, thorough)
  --output, -o     Output format (table, json, markdown)
  --api            Start in API server mode
  --port           API server port (default: 8080)
  --verbose, -v    Enable verbose logging
""")


def run_audit(target: str, profile: str = "standard",
              output_format: str = "table", verbose: bool = False) -> None:
    """Run a complete security audit against a target.

    Args:
        target: Target URL or endpoint to audit.
        profile: Scanning profile name.
        output_format: Output format for results.
        verbose: Enable verbose logging.
    """
    if not CLI_AVAILABLE:
        print("Rich/Typer not available. Using basic output.")
        output_format = "json"

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=False,
    ) as progress:
        progress.add_task("[green]Initializing...", total=None)

        # Initialize core components
        config = ConfigLoader()
        config.load_default("config/default.yaml")

        agent_manager = AgentManager(max_concurrent=4)
        workflow_engine = WorkflowEngine(agent_manager)

        progress.update(
            progress.task_ids[0],
            description=f"[yellow]Auditing: [bold]{target}[/bold] (profile: {profile})",
        )

        # Run the audit
        result = asyncio.run(
            workflow_engine.run_audit(target, profile=profile, config=config.as_dict())
        )

    # Display results
    if output_format == "json":
        print(json.dumps(result.to_dict(), indent=2))
    elif output_format == "markdown":
        print_result_markdown(result)
    else:
        print_result_table(result)


def print_result_table(result: AuditResult) -> None:
    """Print audit results in table format.

    Args:
        result: Audit result to display.
    """
    if not CLI_AVAILABLE:
        print("Results:", result.to_dict())
        return

    # Summary panel
    summary = result.summary or {}
    console.print(Panel(
        f"[bold]Audit Complete[/bold]\n"
        f"  Target: {result.target}\n"
        f"  Profile: {result.profile}\n"
        f"  Status: {result.status.value}\n"
        f"  Vulnerabilities: {summary.get('total_vulnerabilities', 0)} "
        f"(C: {summary.get('critical_count', 0)}, "
        f"H: {summary.get('high_count', 0)}, "
        f"M: {summary.get('medium_count', 0)}, "
        f"L: {summary.get('low_count', 0)})",
        title="Audit Summary",
        border_style="green" if result.status.value == "completed" else "red",
    ))

    # Severity table
    if summary:
        table = Table(title="Findings by Severity")
        table.add_column("Severity", style="bold")
        table.add_column("Count", justify="right")

        severity_data = [
            ("Critical", summary.get("critical_count", 0), "red"),
            ("High", summary.get("high_count", 0), "orange1"),
            ("Medium", summary.get("medium_count", 0), "yellow"),
            ("Low", summary.get("low_count", 0), "blue"),
            ("Info", summary.get("info_count", 0), "white"),
        ]
        for severity, count, color in severity_data:
            table.add_row(f"[{color}]{severity}[/{color}]", str(count))

        console.print(table)

    # Phase status
    if result.phases:
        phase_table = Table(title="Phase Status")
        phase_table.add_column("Phase", style="bold")
        phase_table.add_column("Status")
        phase_table.add_column("Tasks")

        for name, phase in result.phases.items():
            phase_table.add_row(
                name.capitalize(),
                phase.status.value,
                str(len(phase.tasks)),
            )
        console.print(phase_table)


def print_result_markdown(result: AuditResult) -> None:
    """Print audit results in markdown format.

    Args:
        result: Audit result to display.
    """
    summary = result.summary or {}
    lines = [
        f"# Security Audit Results",
        f"",
        f"**Target:** {result.target}",
        f"**Profile:** {result.profile}",
        f"**Status:** {result.status.value}",
        f"**Duration:** {result.duration_seconds:.1f}s" if result.duration_seconds else "",
        f"",
        f"## Summary",
        f"",
        f"| Severity | Count |",
        f"|----------|-------|",
        f"| Critical | {summary.get('critical_count', 0)} |",
        f"| High | {summary.get('high_count', 0)} |",
        f"| Medium | {summary.get('medium_count', 0)} |",
        f"| Low | {summary.get('low_count', 0)} |",
        f"| **Total** | **{summary.get('total_vulnerabilities', 0)}** |",
        f"",
        f"## Phases",
        f"",
    ]
    for name, phase in (result.phases or {}).items():
        lines.append(f"- **{name}**: {phase.status.value} ({len(phase.tasks)} tasks)")

    print("\n".join(lines))


def run_api(host: str = "0.0.0.0", port: int = 8080) -> None:
    """Start the FastAPI API server.

    Args:
        host: Host to bind to.
        port: Port to listen on.
    """
    if not API_AVAILABLE:
        print("Error: API dependencies not installed. Run: pip install fastapi uvicorn")
        sys.exit(1)

    from fastapi import FastAPI, HTTPException, Query
    from pydantic import BaseModel

    api_app = FastAPI(
        title="Security Auditor API",
        description="Local-First Autonomous Security Auditing Appliance",
        version="0.1.0",
    )

    class AuditRequest(BaseModel):
        target: str
        profile: str = "standard"

    class AuditStatus(BaseModel):
        workflow_id: str
        status: str
        target: str

    audits_store: Dict[str, AuditResult] = {}

    @api_app.get("/")
    async def root():
        return {
            "service": "Security Auditor",
            "version": "0.1.0",
            "endpoints": {
                "/audit": "POST - Run a new audit",
                "/audit/{workflow_id}": "GET - Get audit results",
                "/audits": "GET - List all audits",
                "/health": "GET - Health check",
            },
        }

    @api_app.post("/audit", response_model=AuditStatus)
    async def start_audit(request: AuditRequest):
        config = ConfigLoader()
        config.load_default("config/default.yaml")
        agent_manager = AgentManager(max_concurrent=4)
        workflow_engine = WorkflowEngine(agent_manager)

        result = await workflow_engine.run_audit(
            request.target, profile=request.profile, config=config.as_dict()
        )
        audits_store[result.workflow_id] = result

        return AuditStatus(
            workflow_id=result.workflow_id,
            status=result.status.value,
            target=result.target,
        )

    @api_app.get("/audit/{workflow_id}")
    async def get_audit(workflow_id: str):
        result = audits_store.get(workflow_id)
        if not result:
            raise HTTPException(status_code=404, detail="Audit not found")
        return result.to_dict()

    @api_app.get("/audits")
    async def list_audits():
        return [r.to_dict() for r in audits_store.values()]

    @api_app.get("/health")
    async def health():
        return {"status": "healthy", "timestamp": datetime.now(timezone.utc).isoformat()}

    logger.info(f"Starting API server on {host}:{port}")
    uvicorn.run(api_app, host=host, port=port, log_level="info")


def run_scan(target: str, profile: str = "standard") -> Dict[str, Any]:
    """Programmatic entry point for running a scan.

    Args:
        target: Target URL to audit.
        profile: Scanning profile name.

    Returns:
        Audit result as dictionary.
    """
    config = ConfigLoader()
    config.load_default("config/default.yaml")
    config.load_env("SA_")

    agent_manager = AgentManager(max_concurrent=config.get("max_concurrent_tasks", 4))
    workflow_engine = WorkflowEngine(agent_manager)

    result = asyncio.run(
        workflow_engine.run_audit(target, profile=profile, config=config.as_dict())
    )
    return result.to_dict()


if __name__ == "__main__":
    main_cli()
