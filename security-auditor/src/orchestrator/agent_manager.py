"""Agent lifecycle and communication manager.

Orchestrates the pool of specialized agents (crawler, scanner, analyzer, patcher)
with event-driven message passing between them. Manages agent lifecycle,
task distribution, and result aggregation.
"""

import asyncio
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set
from concurrent.futures import ThreadPoolExecutor

from ..utils.logger import Logger

logger = Logger.get_logger("orchestrator")


class AgentStatus(Enum):
    """Status of an individual agent in the pool."""
    IDLE = "idle"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AgentType(Enum):
    """Types of specialized agents available in the system."""
    CRAWLER = "crawler"
    SCANNER = "scanner"
    ANALYZER = "analyzer"
    PATCHER = "patcher"
    ORCHESTRATOR = "orchestrator"


@dataclass
class AgentTask:
    """A unit of work assigned to an agent."""

    id: str = field(default_factory=lambda: f"task-{uuid.uuid4().hex[:8]}")
    type: AgentType = AgentType.CRAWLER
    name: str = ""
    params: Dict[str, Any] = field(default_factory=dict)
    priority: int = 0
    depends_on: List[str] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    status: AgentStatus = AgentStatus.IDLE
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


@dataclass
class AgentEvent:
    """Event message passed between agents for communication."""

    type: str
    source: str
    target: str
    data: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    correlation_id: Optional[str] = None


class AgentManager:
    """Manages the lifecycle and communication of specialized auditing agents.

    Features:
    - Agent registration and lifecycle management
    - Task queue with priority and dependency resolution
    - Event-driven inter-agent communication
    - Parallel execution with configurable concurrency
    - Result aggregation and error handling

    Usage:
        manager = AgentManager()
        manager.register_handler(AgentType.CRAWLER, my_crawl_fn)
        task = AgentTask(type=AgentType.CRAWLER, name="crawl-main", params={"url": "http://..."})
        manager.submit_task(task)
        await manager.run_all()
    """

    def __init__(self, max_concurrent: int = 4) -> None:
        self._handlers: Dict[AgentType, Callable] = {}
        self._task_queue: List[AgentTask] = []
        self._active_tasks: Dict[str, AgentTask] = {}
        self._completed_tasks: Dict[str, AgentTask] = {}
        self._event_bus: List[AgentEvent] = []
        self._event_subscribers: Dict[str, List[Callable]] = {}
        self._max_concurrent = max_concurrent
        self._executor = ThreadPoolExecutor(max_workers=max_concurrent)
        self._is_running = False

    @property
    def is_running(self) -> bool:
        """Check if the manager is currently processing tasks."""
        return self._is_running

    @property
    def task_count(self) -> Dict[str, int]:
        """Get counts of tasks by status."""
        return {
            "queued": len(self._task_queue),
            "active": len(self._active_tasks),
            "completed": len(self._completed_tasks),
        }

    def register_handler(self, agent_type: AgentType, handler: Callable) -> None:
        """Register a handler function for a specific agent type.

        Args:
            agent_type: The type of agent this handler serves.
            handler: Async or sync function that accepts AgentTask and returns dict.
        """
        self._handlers[agent_type] = handler
        logger.info(
            f"Handler registered for {agent_type.value}",
            extra={"component": "agent_manager"},
        )

    def submit_task(self, task: AgentTask) -> str:
        """Submit a task to the queue for processing.

        Args:
            task: AgentTask to execute.

        Returns:
            Task ID for tracking.
        """
        task.status = AgentStatus.IDLE
        self._task_queue.append(task)
        logger.info(
            f"Task submitted: {task.name} ({task.type.value})",
            extra={"component": "agent_manager", "task_id": task.id},
        )
        return task.id

    def submit_batch(self, tasks: List[AgentTask]) -> List[str]:
        """Submit multiple tasks at once.

        Args:
            tasks: List of AgentTask objects.

        Returns:
            List of task IDs.
        """
        return [self.submit_task(t) for t in tasks]

    def cancel_task(self, task_id: str) -> bool:
        """Cancel a queued or active task.

        Args:
            task_id: ID of the task to cancel.

        Returns:
            True if cancelled, False if task not found or already completed.
        """
        # Check queue
        for task in self._task_queue:
            if task.id == task_id:
                self._task_queue.remove(task)
                task.status = AgentStatus.CANCELLED
                self._completed_tasks[task_id] = task
                logger.info(f"Task cancelled from queue: {task.name}")
                return True
        # Check active
        if task_id in self._active_tasks:
            task = self._active_tasks[task_id]
            task.status = AgentStatus.CANCELLED
            self._completed_tasks[task_id] = task
            del self._active_tasks[task_id]
            logger.info(f"Task cancelled while active: {task.name}")
            return True
        return False

    def get_task(self, task_id: str) -> Optional[AgentTask]:
        """Get a task by its ID.

        Args:
            task_id: Task identifier.

        Returns:
            AgentTask or None.
        """
        all_tasks = self._task_queue + list(self._active_tasks.values()) + list(self._completed_tasks.values())
        for task in all_tasks:
            if task.id == task_id:
                return task
        return None

    def get_results(self, task_type: Optional[AgentType] = None) -> List[Dict[str, Any]]:
        """Get results from all completed tasks, optionally filtered by type.

        Args:
            task_type: Optional agent type filter.

        Returns:
            List of result dictionaries.
        """
        results = []
        for task in self._completed_tasks.values():
            if task_type is None or task.type == task_type:
                if task.result is not None:
                    results.append({
                        "task_id": task.id,
                        "task_name": task.name,
                        "type": task.type.value,
                        "status": task.status.value,
                        "result": task.result,
                    })
        return results

    # ─── Event Bus ───────────────────────────────────────────────

    def publish_event(self, event: AgentEvent) -> None:
        """Publish an event to the event bus for inter-agent communication.

        Args:
            event: AgentEvent to publish.
        """
        self._event_bus.append(event)
        logger.debug(
            f"Event: {event.type} from {event.source} to {event.target}",
            extra={"component": "event_bus"},
        )
        # Notify subscribers
        if event.type in self._event_subscribers:
            for callback in self._event_subscribers[event.type]:
                try:
                    callback(event)
                except Exception as e:
                    logger.error(f"Event handler error: {e}")

    def subscribe(self, event_type: str, callback: Callable) -> None:
        """Subscribe to a specific event type.

        Args:
            event_type: Event type string to subscribe to.
            callback: Function to call when event is published.
        """
        if event_type not in self._event_subscribers:
            self._event_subscribers[event_type] = []
        self._event_subscribers[event_type].append(callback)

    def get_events(self, event_type: Optional[str] = None) -> List[AgentEvent]:
        """Get all events, optionally filtered by type.

        Args:
            event_type: Optional event type filter.

        Returns:
            List of matching events.
        """
        if event_type:
            return [e for e in self._event_bus if e.type == event_type]
        return self._event_bus.copy()

    # ─── Execution ──────────────────────────────────────────────

    async def run_all(self) -> Dict[str, Any]:
        """Process all queued tasks respecting dependencies and concurrency limits.

        Returns:
            Summary of all task results.
        """
        self._is_running = True
        logger.info(
            f"Starting task processing: {len(self._task_queue)} tasks queued",
            extra={"component": "agent_manager"},
        )

        try:
            while self._task_queue and self._is_running:
                ready_tasks = self._get_ready_tasks()
                if not ready_tasks:
                    # Wait for active tasks to complete
                    if self._active_tasks:
                        await asyncio.sleep(0.1)
                        continue
                    else:
                        break

                # Execute ready tasks within concurrency limits
                available_slots = self._max_concurrent - len(self._active_tasks)
                batch = ready_tasks[:available_slots]

                for task in batch:
                    self._task_queue.remove(task)
                    self._active_tasks[task.id] = task
                    asyncio.create_task(self._execute_task(task))

                # Brief yield to allow task execution
                await asyncio.sleep(0.05)

            # Wait for remaining active tasks
            while self._active_tasks:
                await asyncio.sleep(0.1)

        finally:
            self._is_running = False

        summary = {
            "total": len(self._completed_tasks),
            "completed": sum(1 for t in self._completed_tasks.values() if t.status == AgentStatus.COMPLETED),
            "failed": sum(1 for t in self._completed_tasks.values() if t.status == AgentStatus.FAILED),
            "cancelled": sum(1 for t in self._completed_tasks.values() if t.status == AgentStatus.CANCELLED),
        }
        logger.info(
            f"Task processing complete: {summary}",
            extra={"component": "agent_manager"},
        )
        return summary

    def run_sync(self) -> Dict[str, Any]:
        """Synchronously process all queued tasks.

        Returns:
            Summary of task results.
        """
        import asyncio
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(self.run_all())
        finally:
            loop.close()

    def stop(self) -> None:
        """Stop all task processing."""
        self._is_running = False
        logger.info("Agent manager stopped", extra={"component": "agent_manager"})

    def clear(self) -> None:
        """Clear all tasks, results, and events."""
        self._task_queue.clear()
        self._active_tasks.clear()
        self._completed_tasks.clear()
        self._event_bus.clear()
        logger.info("Agent manager cleared", extra={"component": "agent_manager"})

    # ─── Internal ───────────────────────────────────────────────

    def _get_ready_tasks(self) -> List[AgentTask]:
        """Get tasks whose dependencies are all satisfied.

        Returns:
            List of tasks ready for execution.
        """
        completed_ids = set(self._completed_tasks.keys())
        ready = []
        for task in self._task_queue:
            if task.status == AgentStatus.IDLE:
                deps_satisfied = all(dep in completed_ids for dep in task.depends_on)
                if deps_satisfied:
                    ready.append(task)
        # Sort by priority (higher number = higher priority)
        ready.sort(key=lambda t: t.priority, reverse=True)
        return ready

    async def _execute_task(self, task: AgentTask) -> None:
        """Execute a single task using its registered handler.

        Args:
            task: The task to execute.
        """
        handler = self._handlers.get(task.type)
        if handler is None:
            task.status = AgentStatus.FAILED
            task.error = f"No handler registered for {task.type.value}"
            self._active_tasks.pop(task.id, None)
            self._completed_tasks[task.id] = task
            logger.error(task.error, extra={"component": "agent_manager", "task_id": task.id})
            return

        task.status = AgentStatus.RUNNING
        logger.info(
            f"Executing task: {task.name} ({task.type.value})",
            extra={"component": "agent_manager", "task_id": task.id},
        )

        try:
            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(self._executor, handler, task)
            task.result = result
            task.status = AgentStatus.COMPLETED

            # Publish completion event
            self.publish_event(AgentEvent(
                type=f"{task.type.value}.completed",
                source=task.type.value,
                target="orchestrator",
                data={"task_id": task.id, "task_name": task.name, "result": result},
                correlation_id=task.id,
            ))

            logger.info(
                f"Task completed: {task.name}",
                extra={"component": "agent_manager", "task_id": task.id},
            )

        except Exception as e:
            task.status = AgentStatus.FAILED
            task.error = str(e)

            self.publish_event(AgentEvent(
                type=f"{task.type.value}.failed",
                source=task.type.value,
                target="orchestrator",
                data={"task_id": task.id, "task_name": task.name, "error": str(e)},
                correlation_id=task.id,
            ))

            logger.error(
                f"Task failed: {task.name} - {e}",
                extra={"component": "agent_manager", "task_id": task.id},
            )

        finally:
            self._active_tasks.pop(task.id, None)
            self._completed_tasks[task.id] = task
