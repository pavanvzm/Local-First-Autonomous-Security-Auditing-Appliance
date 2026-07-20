"""Configuration loader for the security auditing appliance.

Loads and merges YAML configuration from multiple sources:
1. Built-in defaults
2. User-provided config files
3. Environment variable overrides
4. Command-line arguments

Supports nested key access and runtime validation.
"""

import os
from pathlib import Path
from typing import Any, Dict, Optional, List
from copy import deepcopy

import yaml


class ConfigValidationError(Exception):
    """Raised when configuration validation fails."""

    pass


class ConfigLoader:
    """Hierarchical configuration loader with merging and validation.

    Usage:
        config = ConfigLoader()
        config.load_default("config/default.yaml")
        config.load_file("config/local.yaml")
        config.load_env(prefix="SA_")
        value = config.get("scanner.non_destructive_only")
    """

    def __init__(self) -> None:
        self._config: Dict[str, Any] = {}
        self._loaded_files: List[str] = []

    def load_default(self, path: str) -> "ConfigLoader":
        """Load default configuration from embedded or filesystem path.

        Args:
            path: Path to default YAML config file.

        Returns:
            Self for chaining.
        """
        resolved = self._resolve_path(path)
        if resolved.exists():
            self._merge_file(str(resolved))
        return self

    def load_file(self, path: str) -> "ConfigLoader":
        """Load and merge a user configuration file.

        Args:
            path: Path to user YAML config file.

        Returns:
            Self for chaining.
        """
        resolved = self._resolve_path(path)
        if resolved.exists():
            self._merge_file(str(resolved))
        else:
            # Non-fatal: user config is optional
            pass
        return self

    def load_env(self, prefix: str = "SA_") -> "ConfigLoader":
        """Load configuration from environment variables with given prefix.

        Supports nested keys via double-underscore separators.
        Example: SA_CRAWLER__MAX_DEPTH=5 sets config["crawler"]["max_depth"]

        Args:
            prefix: Environment variable prefix (default: SA_).

        Returns:
            Self for chaining.
        """
        env_config: Dict[str, Any] = {}
        for key, value in os.environ.items():
            if not key.startswith(prefix):
                continue
            stripped = key[len(prefix) :].lower()
            parts = stripped.split("__")
            current = env_config
            for part in parts[:-1]:
                if part not in current:
                    current[part] = {}
                current = current[part]
            # Type-coerce the value
            final_key = parts[-1]
            current[final_key] = self._coerce_value(value)

        self._deep_merge(self._config, env_config)
        return self

    def load_dict(self, overrides: Dict[str, Any]) -> "ConfigLoader":
        """Merge a dictionary of overrides into the configuration.

        Args:
            overrides: Dictionary of configuration values.

        Returns:
            Self for chaining.
        """
        self._deep_merge(self._config, overrides)
        return self

    def get(self, key_path: str, default: Any = None) -> Any:
        """Get a configuration value by dot-separated key path.

        Args:
            key_path: Dot-separated path (e.g., "scanner.non_destructive_only").
            default: Default value if key is not found.

        Returns:
            Configuration value or default.
        """
        parts = key_path.split(".")
        current = self._config
        for part in parts:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return default
        return current

    def set(self, key_path: str, value: Any) -> "ConfigLoader":
        """Set a configuration value by dot-separated key path.

        Args:
            key_path: Dot-separated path.
            value: Value to set.

        Returns:
            Self for chaining.
        """
        parts = key_path.split(".")
        current = self._config
        for part in parts[:-1]:
            if part not in current:
                current[part] = {}
            current = current[part]
        current[parts[-1]] = value
        return self

    def as_dict(self) -> Dict[str, Any]:
        """Return the full configuration as a dictionary.

        Returns:
            Deep copy of the configuration.
        """
        return deepcopy(self._config)

    def loaded_files(self) -> List[str]:
        """Return list of loaded configuration files.

        Returns:
            List of file paths.
        """
        return self._loaded_files.copy()

    def _resolve_path(self, path: str) -> Path:
        """Resolve a config file path relative to project root.

        Args:
            path: Relative or absolute file path.

        Returns:
            Resolved Path object.
        """
        p = Path(path)
        if p.is_absolute():
            return p
        # Search upward from the current working directory for the project root
        cwd = Path.cwd()
        return cwd / p

    def _merge_file(self, path: str) -> None:
        """Load and merge a single YAML file.

        Args:
            path: Absolute path to YAML file.
        """
        with open(path, "r") as f:
            data = yaml.safe_load(f)
        if data and isinstance(data, dict):
            self._deep_merge(self._config, data)
            self._loaded_files.append(path)

    def _deep_merge(self, base: Dict[str, Any], override: Dict[str, Any]) -> None:
        """Recursively merge override dict into base dict.

        Args:
            base: Base configuration dictionary (mutated in place).
            override: Override dictionary.
        """
        for key, value in override.items():
            if key in base and isinstance(base[key], dict) and isinstance(value, dict):
                self._deep_merge(base[key], value)
            else:
                base[key] = deepcopy(value)

    @staticmethod
    def _coerce_value(value: str) -> Any:
        """Coerce a string environment variable to the appropriate Python type.

        Args:
            value: String value from environment variable.

        Returns:
            Coerced value (bool, int, float, or str).
        """
        # Boolean coercion
        if value.lower() in ("true", "yes", "1"):
            return True
        if value.lower() in ("false", "no", "0"):
            return False
        # Integer coercion
        try:
            return int(value)
        except ValueError:
            pass
        # Float coercion
        try:
            return float(value)
        except ValueError:
            pass
        # String
        return value

    def validate_required_keys(self, required_keys: List[str]) -> None:
        """Validate that all required configuration keys are present.

        Args:
            required_keys: List of dot-separated key paths.

        Raises:
            ConfigValidationError: If any required key is missing.
        """
        missing = [key for key in required_keys if self.get(key) is None]
        if missing:
            raise ConfigValidationError(
                f"Missing required configuration keys: {', '.join(missing)}"
            )
