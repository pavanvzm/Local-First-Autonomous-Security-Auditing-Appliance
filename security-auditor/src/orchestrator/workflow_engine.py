"""Workflow engine for defining and executing multi-phase security audits.

Defines audit pipelines as ordered sequences of phases, manages phase
transitions, and provides pre-built audit workflows for different
scanning profiles (quick, standard, thorough).
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Callable

from ..utils.logger import Logger
from .agent_manager import AgentManager, AgentTask, AgentType, AgentEvent

logger = Logger.get_logger("orchestrator")


class PhaseStatus(Enum):
    """Status of an audit phase."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


class AuditStatus(Enum):
    """Overall status of an audit workflow."""
    CREATED = "created"
    INITIALIZING = "initializing"
    CRAWLING = "crawling"
    SCANNING = "scanning"
    ANALYZING = "analyzing"
    PATCHING = "patching"
    REPORTING = "reporting"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class AuditPhase:
    """A single phase within an audit workflow."""

    name: str
    agent_type: AgentType
    tasks: List[AgentTask] = field(default_factory=list)
    status: PhaseStatus = PhaseStatus.PENDING
    depends_on: List[str] = field(default_factory=list)
    config_override: Dict[str, Any] = field(default_factory=dict)

    def add_task(self, task: AgentTask) -> None:
        """Add a task to this phase.

        Args:
            task: AgentTask to add.
        """
        self.tasks.append(task)


@dataclass
class AuditResult:
    """Complete result from an audit workflow."""

    workflow_id: str
    target: str
    status: AuditStatus
    profile: str
    phases: Dict[str, AuditPhase] = field(default_factory=dict)
    summary: Dict[str, Any] = field(default_factory=dict)
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    error: Optional[str] = None

    @property
    def duration_seconds(self) -> Optional[float]:
        """Calculate audit duration if both times are set."""
        if self.start_time and self.end_time:
            start = datetime.fromisoformat(self.start_time)
            end = datetime.fromisoformat(self.end_time)
            return (end - start).total_seconds()
        return None

    @property
    def vulnerability_count(self) -> int:
        """Get total number of vulnerabilities found."""
        return self.summary.get("total_vulnerabilities", 0)

    @property
    def critical_count(self) -> int:
        """Get count of critical severity findings."""
        return self.summary.get("critical_count", 0)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize audit result to dictionary for reporting."""
        return {
            "workflow_id": self.workflow_id,
            "target": self.target,
            "status": self.status.value,
            "profile": self.profile,
            "duration_seconds": self.duration_seconds,
            "summary": self.summary,
            "phases": {
                name: {
                    "name": phase.name,
                    "status": phase.status.value,
                    "task_count": len(phase.tasks),
                }
                for name, phase in self.phases.items()
            },
            "error": self.error,
        }


class WorkflowEngine:
    """Orchestrates multi-phase security audit workflows.

    Manages the complete lifecycle of an audit from initialization through
    crawling, scanning, analysis, patching, and reporting. Supports
    different scanning profiles and custom workflow definitions.

    Usage:
        engine = WorkflowEngine(agent_manager)
        result = await engine.run_audit("http://localhost:3000", profile="standard")
    """

    def __init__(self, agent_manager: AgentManager) -> None:
        self._agent_manager = agent_manager
        self._active_audits: Dict[str, AuditResult] = {}
        self._phase_handlers: Dict[str, Callable] = {}

    def register_phase_handler(self, phase_name: str, handler: Callable) -> None:
        """Register a custom handler for a workflow phase.

        Args:
            phase_name: Name of the phase.
            handler: Function that accepts audit context and returns phase results.
        """
        self._phase_handlers[phase_name] = handler

    async def run_audit(
        self,
        target: str,
        profile: str = "standard",
        config: Optional[Dict[str, Any]] = None,
    ) -> AuditResult:
        """Execute a complete audit workflow against a target.

        Args:
            target: Target URL or endpoint to audit.
            profile: Scanning profile name (quick, standard, thorough).
            config: Optional configuration overrides.

        Returns:
            AuditResult with complete findings.
        """
        workflow_id = f"audit-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
        logger.info(
            f"Starting audit workflow {workflow_id}",
            extra={"component": "workflow", "target": target, "profile": profile},
        )

        result = AuditResult(
            workflow_id=workflow_id,
            target=target,
            status=AuditStatus.INITIALIZING,
            profile=profile,
            start_time=datetime.now(timezone.utc).isoformat(),
        )
        self._active_audits[workflow_id] = result

        try:
            # Build phase pipeline based on profile
            phases = self._build_phases(target, profile, config or {})

            # Execute phases in order
            for phase_name, phase in phases.items():
                result.phases[phase_name] = phase
                result.status = self._phase_to_audit_status(phase_name)

                if phase.status == PhaseStatus.SKIPPED:
                    logger.info(f"Phase skipped: {phase_name}")
                    continue

                phase.status = PhaseStatus.RUNNING
                logger.info(
                    f"Starting phase: {phase_name}",
                    extra={"component": "workflow", "phase": phase_name},
                )

                # Submit phase tasks to agent manager
                for task in phase.tasks:
                    self._agent_manager.submit_task(task)

                # Execute phase (run registered handler or use default)
                phase_handler = self._phase_handlers.get(
                    phase_name, self._default_phase_handler
                )
                await phase_handler(phase, result, config or {})

                # Check if any task failed
                phase_tasks = [
                    self._agent_manager.get_task(t.id) for t in phase.tasks
                ]
                failed_tasks = [t for t in phase_tasks if t and t.status.value == "failed"]
                all_ok = all(
                    t and t.status.value in ("completed", "cancelled")
                    for t in phase_tasks if t
                )

                phase.status = PhaseStatus.COMPLETED if not failed_tasks else PhaseStatus.FAILED
                logger.info(
                    f"Phase completed: {phase_name} ({len(phase.tasks)} tasks, "
                    f"{len(failed_tasks)} failed)",
                    extra={"component": "workflow", "phase": phase_name},
                )

            # Build summary
            result.status = AuditStatus.COMPLETED
            result.summary = self._build_summary(result)
            result.end_time = datetime.now(timezone.utc).isoformat()

            logger.info(
                f"Audit {workflow_id} completed: "
                f"{result.summary.get('total_vulnerabilities', 0)} vulnerabilities found",
                extra={"component": "workflow"},
            )

        except Exception as e:
            result.status = AuditStatus.FAILED
            result.error = str(e)
            result.end_time = datetime.now(timezone.utc).isoformat()
            logger.error(f"Audit failed: {e}", extra={"component": "workflow"})

        return result

    def cancel_audit(self, workflow_id: str) -> bool:
        """Cancel a running audit workflow.

        Args:
            workflow_id: ID of the workflow to cancel.

        Returns:
            True if cancelled, False if not found.
        """
        if workflow_id in self._active_audits:
            self._active_audits[workflow_id].status = AuditStatus.CANCELLED
            self._agent_manager.stop()
            logger.info(f"Audit cancelled: {workflow_id}")
            return True
        return False

    def get_audit(self, workflow_id: str) -> Optional[AuditResult]:
        """Get the result of an audit workflow.

        Args:
            workflow_id: ID of the workflow.

        Returns:
            AuditResult or None.
        """
        return self._active_audits.get(workflow_id)

    def get_all_audits(self) -> List[AuditResult]:
        """Get all audit results.

        Returns:
            List of AuditResult objects.
        """
        return list(self._active_audits.values())

    # ─── Phase Building ─────────────────────────────────────────

    def _build_phases(
        self,
        target: str,
        profile: str,
        config: Dict[str, Any],
    ) -> Dict[str, AuditPhase]:
        """Build the ordered phase pipeline for an audit.

        Args:
            target: Target URL to audit.
            profile: Scanning profile name.
            config: Configuration overrides.

        Returns:
            Ordered dictionary of phase_name -> AuditPhase.
        """
        phases: Dict[str, AuditPhase] = {}

        # Phase 1: Crawl & Discover
        crawl_phase = AuditPhase(
            name="crawl",
            agent_type=AgentType.CRAWLER,
            depends_on=[],
        )
        crawl_phase.add_task(AgentTask(
            type=AgentType.CRAWLER,
            name=f"crawl-{target}",
            params={"target": target, "profile": profile, **config},
        ))
        phases["crawl"] = crawl_phase

        # Phase 2: Scan & Test
        scan_phase = AuditPhase(
            name="scan",
            agent_type=AgentType.SCANNER,
            depends_on=["crawl"],
        )
        scan_phase.add_task(AgentTask(
            type=AgentType.SCANNER,
            name=f"scan-{target}",
            params={"target": target, "profile": profile, **config},
            depends_on=["crawl"],
        ))
        phases["scan"] = scan_phase

        # Phase 3: Analyze
        analyze_phase = AuditPhase(
            name="analyze",
            agent_type=AgentType.ANALYZER,
            depends_on=["scan"],
        )
        analyze_phase.add_task(AgentTask(
            type=AgentType.ANALYZER,
            name=f"analyze-{target}",
            params={"target": target, "profile": profile, **config},
            depends_on=["scan"],
        ))
        phases["analyze"] = analyze_phase

        # Phase 4: Patch (only for standard/thorough profiles)
        if profile in ("standard", "thorough"):
            patch_phase = AuditPhase(
                name="patch",
                agent_type=AgentType.PATCHER,
                depends_on=["analyze"],
            )
            patch_phase.add_task(AgentTask(
                type=AgentType.PATCHER,
                name=f"patch-{target}",
                params={"target": target, "profile": profile, **config},
                depends_on=["analyze"],
            ))
            phases["patch"] = patch_phase

        return phases

    async def _default_phase_handler(
        self,
        phase: AuditPhase,
        result: AuditResult,
        config: Dict[str, Any],
    ) -> None:
        """Default handler that runs agent tasks and waits for completion.

        Args:
            phase: The phase being executed.
            result: The overall audit result being built.
            config: Configuration overrides.
        """
        summary = self._agent_manager.run_sync()
        if summary.get("failed", 0) > 0:
            logger.warning(
                f"{summary['failed']} tasks failed in phase {phase.name}",
                extra={"component": "workflow", "phase": phase.name},
            )

    @staticmethod
    def _phase_to_audit_status(phase_name: str) -> AuditStatus:
        """Map a phase name to the corresponding audit status.

        Args:
            phase_name: Name of the phase.

        Returns:
            Corresponding AuditStatus.
        """
        mapping = {
            "init": AuditStatus.INITIALIZING,
            "crawl": AuditStatus.CRAWLING,
            "scan": AuditStatus.SCANNING,
            "analyze": AuditStatus.ANALYZING,
            "patch": AuditStatus.PATCHING,
            "report": AuditStatus.REPORTING,
        }
        return mapping.get(phase_name, AuditStatus.RUNNING)

    @staticmethod
    def _build_summary(result: AuditResult) -> Dict[str, Any]:
        """Build a summary dictionary from completed audit results.

        Args:
            result: Completed audit result.

        Returns:
            Summary dictionary with counts and statistics.
        """
        all_results = []
        for phase in result.phases.values():
            for task in phase.tasks:
                if task.result:
                    all_results.append(task.result)

        # Aggregate vulnerability counts
        vulnerabilities = []
        for r in all_results:
            if isinstance(r, dict):
                for key in ("vulnerabilities", "findings", "issues"):
                    items = r.get(key, [])
                    if isinstance(items, list):
                        vulnerabilities.extend(items)

        vuln_by_severity: Dict[str, int] = {}
        for v in vulnerabilities:
            sev = v.get("severity", "info") if isinstance(v, dict) else "info"
            vuln_by_severity[sev] = vuln_by_severity.get(sev, 0) + 1

        return {
            "total_vulnerabilities": len(vulnerabilities),
            "critical_count": vuln_by_severity.get("critical", 0),
            "high_count": vuln_by_severity.get("high", 0),
            "medium_count": vuln_by_severity.get("medium", 0),
            "low_count": vuln_by_severity.get("low", 0),
            "info_count": vuln_by_severity.get("info", 0),
            "services_scanned": len(set(
                r.get("service_name", "") for r in all_results
                if isinstance(r, dict)
            )),
            "endpoints_scanned": len(set(
                r.get("endpoint_url", "") for r in all_results
                if isinstance(r, dict)
            )),
            "phases_completed": sum(
                1 for p in result.phases.values()
                if p.status == PhaseStatus.COMPLETED
            ),
            "phases_failed": sum(
                1 for p in result.phases.values()
                if p.status == PhaseStatus.FAILED
            ),
        }
