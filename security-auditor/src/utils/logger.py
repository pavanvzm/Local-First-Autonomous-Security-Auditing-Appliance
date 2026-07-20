"""Logging utility for the security auditing appliance.

Provides structured, configurable logging with support for:
- File and console output
- Log levels (DEBUG, INFO, WARNING, ERROR, CRITICAL)
- JSON-formatted logging for machine parsing
- Component-level log filtering
"""

import logging
import logging.handlers
import json
import sys
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional, Dict, Any


class JSONFormatter(logging.Formatter):
    """Format log records as JSON objects for structured logging."""

    def format(self, record: logging.LogRecord) -> str:
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }
        if hasattr(record, "component"):
            log_entry["component"] = record.component
        if record.exc_info and record.exc_info[0]:
            log_entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(log_entry)


class Logger:
    """Centralized logger with support for component-level filtering.

    Usage:
        logger = Logger.get_logger("crawler")
        logger.info("Starting crawl on target", extra={"component": "web_crawler"})
    """

    _instances: Dict[str, logging.Logger] = {}
    _initialized: bool = False

    def __init__(
        self,
        log_level: str = "INFO",
        log_file: Optional[str] = None,
        json_format: bool = False,
    ) -> None:
        self.log_level = getattr(logging, log_level.upper(), logging.INFO)
        self.log_file = log_file
        self.json_format = json_format
        self._configure_root()

    def _configure_root(self) -> None:
        """Configure the root logger with console and optional file handlers."""
        root_logger = logging.getLogger()
        root_logger.setLevel(self.log_level)

        # Remove existing handlers to prevent duplicates
        root_logger.handlers.clear()

        # Console handler
        console_handler = logging.StreamHandler(sys.stdout)
        if self.json_format:
            console_handler.setFormatter(JSONFormatter())
        else:
            console_handler.setFormatter(
                logging.Formatter(
                    "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
                    datefmt="%Y-%m-%dT%H:%M:%S%z",
                )
            )
        root_logger.addHandler(console_handler)

        # File handler (if configured)
        if self.log_file:
            log_path = Path(self.log_file)
            log_path.parent.mkdir(parents=True, exist_ok=True)

            file_handler = logging.handlers.RotatingFileHandler(
                filename=str(log_path),
                maxBytes=10 * 1024 * 1024,  # 10 MB
                backupCount=5,
            )
            if self.json_format:
                file_handler.setFormatter(JSONFormatter())
            else:
                file_handler.setFormatter(
                    logging.Formatter(
                        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
                        datefmt="%Y-%m-%dT%H:%M:%S%z",
                    )
                )
            root_logger.addHandler(file_handler)

        self._initialized = True

    @classmethod
    def get_logger(cls, name: str) -> logging.Logger:
        """Get or create a named logger instance.

        Args:
            name: The logger name (typically the component/module name).

        Returns:
            Configured logger instance.
        """
        if name not in cls._instances:
            logger = logging.getLogger(name)
            cls._instances[name] = logger
        return cls._instances[name]

    @classmethod
    def set_level(cls, level: str) -> None:
        """Dynamically change the log level across all loggers.

        Args:
            level: One of DEBUG, INFO, WARNING, ERROR, CRITICAL.
        """
        numeric_level = getattr(logging, level.upper(), logging.INFO)
        logging.getLogger().setLevel(numeric_level)
        for logger in cls._instances.values():
            logger.setLevel(numeric_level)
