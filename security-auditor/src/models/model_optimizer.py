"""Model optimization and hardware resource management.

Handles model quantization selection, GPU/CPU inference orchestration,
memory management, and performance optimization for local LLM inference.
"""

import os
import gc
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from dataclasses import dataclass
import json

from ..utils.logger import Logger
from .llm_loader import LLMLoader, ModelSize

logger = Logger.get_logger("models")


@dataclass
class HardwareProfile:
    """Detected hardware capabilities of the host system."""

    cpu_cores: int
    ram_total_gb: float
    ram_available_gb: float
    has_gpu: bool
    gpu_name: Optional[str] = None
    gpu_vram_gb: Optional[float] = None
    platform: str = "linux"

    def recommended_model_size(self) -> ModelSize:
        """Recommend the optimal model size based on hardware.

        Returns:
            Appropriate ModelSize for this hardware.
        """
        if self.has_gpu and self.gpu_vram_gb and self.gpu_vram_gb >= 24:
            return ModelSize.LARGE
        if self.ram_available_gb >= 32:
            return ModelSize.MEDIUM
        if self.ram_available_gb >= 16:
            return ModelSize.SMALL
        return ModelSize.TINY

    def recommended_gpu_layers(self) -> int:
        """Calculate optimal GPU offloading layers.

        For 70B models with ~80 layers, 24GB VRAM ≈ 40 layers offloaded.
        For 13B models with ~40 layers, 10GB VRAM ≈ 20 layers offloaded.

        Returns:
            Number of layers to offload to GPU.
        """
        if not self.has_gpu or not self.gpu_vram_gb:
            return 0
        # Rough heuristic: each layer ≈ 0.6 GB for 70B Q4, 0.25 GB for 13B
        vram = self.gpu_vram_gb
        if vram >= 24:
            return -1  # Offload all layers
        elif vram >= 12:
            return 40
        elif vram >= 8:
            return 20
        elif vram >= 4:
            return 10
        return 0

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary for logging/reporting."""
        return {
            "cpu_cores": self.cpu_cores,
            "ram_total_gb": round(self.ram_total_gb, 1),
            "ram_available_gb": round(self.ram_available_gb, 1),
            "has_gpu": self.has_gpu,
            "gpu_name": self.gpu_name,
            "gpu_vram_gb": round(self.gpu_vram_gb, 1) if self.gpu_vram_gb else None,
            "platform": self.platform,
        }


@dataclass
class OptimizationConfig:
    """Configuration for model optimization strategies."""

    enable_quantization_override: bool = False
    prefer_quantization: str = "Q4_K_M"
    enable_cpu_fallback: bool = True
    enable_memory_optimization: bool = True
    max_memory_usage_gb: Optional[float] = None
    enable_model_caching: bool = True
    cache_dir: str = "models/cache/"
    enable_performance_monitoring: bool = True


class ModelOptimizer:
    """Hardware-aware model optimization and resource management.

    Features:
    - Hardware profiling and model size recommendation
    - Automatic GPU/CPU inference orchestration
    - Memory monitoring and optimization
    - Performance benchmarking

    Usage:
        optimizer = ModelOptimizer()
        profile = optimizer.profile_hardware()
        config = optimizer.optimize_for_hardware(profile)
    """

    def __init__(self, config: Optional[OptimizationConfig] = None) -> None:
        self._config = config or OptimizationConfig()
        self._performance_metrics: Dict[str, List[float]] = {}
        self._profile: Optional[HardwareProfile] = None

    def profile_hardware(self) -> HardwareProfile:
        """Profile the host system's hardware capabilities.

        Returns:
            HardwareProfile with detected specifications.
        """
        import psutil

        cpu_cores = os.cpu_count() or 4
        ram = psutil.virtual_memory()

        profile = HardwareProfile(
            cpu_cores=cpu_cores,
            ram_total_gb=ram.total / (1024 ** 3),
            ram_available_gb=ram.available / (1024 ** 3),
            has_gpu=False,
            platform=self._detect_platform(),
        )

        # Check for NVIDIA GPU
        try:
            import subprocess
            result = subprocess.run(
                [
                    "nvidia-smi",
                    "--query-gpu=name,memory.total,memory.free",
                    "--format=csv,noheader,nounits",
                ],
                capture_output=True, text=True, timeout=5,
            )
            if result.returncode == 0 and result.stdout.strip():
                lines = result.stdout.strip().split("\n")
                for line in lines:
                    parts = [p.strip() for p in line.split(",")]
                    if len(parts) >= 3:
                        profile.has_gpu = True
                        profile.gpu_name = parts[0]
                        profile.gpu_vram_gb = float(parts[1]) / 1024
                        break
        except (FileNotFoundError, subprocess.TimeoutExpired, ValueError):
            pass

        self._profile = profile
        logger.info(
            "Hardware profiled",
            extra={"component": "optimizer", "hardware": profile.to_dict()},
        )
        return profile

    def optimize_for_hardware(self, profile: Optional[HardwareProfile] = None) -> Dict[str, Any]:
        """Generate optimal model configuration based on hardware.

        Args:
            profile: Hardware profile. Auto-detects if not provided.

        Returns:
            Dictionary with optimized configuration parameters.
        """
        if profile is None:
            profile = self.profile_hardware()

        model_size = profile.recommended_model_size()
        gpu_layers = profile.recommended_gpu_layers()

        config: Dict[str, Any] = {
            "recommended_model_size": model_size.value,
            "gpu_layers": gpu_layers,
            "context_length": self._recommend_context_length(profile),
            "batch_size": self._recommend_batch_size(profile),
            "threads": min(profile.cpu_cores, 8),
            "use_mlock": profile.ram_available_gb > 32,
            "use_mmap": True,
        }

        logger.info(
            f"Optimized config for {model_size.value} model",
            extra={"component": "optimizer", "config": config},
        )
        return config

    def estimate_memory_requirements(self, model_size: ModelSize) -> Dict[str, float]:
        """Estimate memory requirements for a given model size.

        Args:
            model_size: Target model size.

        Returns:
            Dictionary with estimated RAM/VRAM requirements in GB.
        """
        estimates = {
            ModelSize.TINY: {"ram_gb": 4.0, "vram_gb": 2.0},
            ModelSize.SMALL: {"ram_gb": 8.0, "vram_gb": 6.0},
            ModelSize.MEDIUM: {"ram_gb": 16.0, "vram_gb": 10.0},
            ModelSize.LARGE: {"ram_gb": 48.0, "vram_gb": 24.0},
        }
        return estimates.get(model_size, {"ram_gb": 8.0, "vram_gb": 6.0})

    def check_compatibility(self, model_size: ModelSize) -> Tuple[bool, List[str]]:
        """Check if the current hardware can run a given model size.

        Args:
            model_size: Target model size to evaluate.

        Returns:
            Tuple of (is_compatible, list_of_warnings).
        """
        if self._profile is None:
            self.profile_hardware()
        profile = self._profile
        warnings: List[str] = []

        if profile is None:
            return False, ["Hardware not profiled"]

        estimates = self.estimate_memory_requirements(model_size)
        ram_required = estimates["ram_gb"]
        vram_required = estimates["vram_gb"]

        if profile.ram_total_gb < ram_required:
            warnings.append(
                f"System RAM ({profile.ram_total_gb:.1f} GB) is less than "
                f"recommended ({ram_required} GB) for {model_size.value} model"
            )

        if vram_required > 0:
            if not profile.has_gpu:
                warnings.append(
                    f"No GPU detected. {model_size.value} model will use CPU only "
                    f"(slower, but functional)"
                )
            elif profile.gpu_vram_gb and profile.gpu_vram_gb < vram_required:
                warnings.append(
                    f"GPU VRAM ({profile.gpu_vram_gb:.1f} GB) is less than "
                    f"recommended ({vram_required} GB). Some layers will use CPU."
                )

        is_compatible = len([w for w in warnings if "less than recommended" in w]) == 0
        if not is_compatible:
            warnings.append("Consider using a smaller model size")

        return is_compatible, warnings

    def optimize_prompt(
        self,
        prompt: str,
        max_context: int = 4096,
    ) -> str:
        """Optimize a prompt to fit within context window constraints.

        Truncates and prioritizes the most important parts of the input.

        Args:
            prompt: Original prompt text.
            max_context: Maximum context window size.

        Returns:
            Truncated/optimized prompt.
        """
        # Rough estimate: 1 token ≈ 4 characters
        max_chars = max_context * 4
        if len(prompt) <= max_chars:
            return prompt

        # Keep the beginning (instructions) and end (question), trim middle
        half_limit = max_chars // 2
        return prompt[:half_limit] + "\n\n[...truncated for context window...]\n\n" + prompt[-half_limit:]

    def log_performance(
        self,
        operation: str,
        duration_ms: float,
        tokens_per_second: Optional[float] = None,
    ) -> None:
        """Record a performance metric for analysis.

        Args:
            operation: Name of the operation.
            duration_ms: Duration in milliseconds.
            tokens_per_second: Optional throughput metric.
        """
        if operation not in self._performance_metrics:
            self._performance_metrics[operation] = []
        self._performance_metrics[operation].append(duration_ms)

        if tokens_per_second is not None:
            metric_name = f"{operation}_tps"
            if metric_name not in self._performance_metrics:
                self._performance_metrics[metric_name] = []
            self._performance_metrics[metric_name].append(tokens_per_second)

    def get_performance_summary(self) -> Dict[str, Dict[str, float]]:
        """Get summary statistics of performance metrics.

        Returns:
            Dictionary of operation -> {mean, median, min, max, count}.
        """
        summary: Dict[str, Dict[str, float]] = {}
        for operation, values in self._performance_metrics.items():
            if values:
                import statistics
                summary[operation] = {
                    "mean": statistics.mean(values),
                    "median": statistics.median(values),
                    "min": min(values),
                    "max": max(values),
                    "count": len(values),
                }
        return summary

    def free_memory(self) -> None:
        """Force garbage collection and clear GPU cache."""
        gc.collect()
        try:
            import torch
            if torch.cuda.is_available():
                torch.cuda.empty_cache()
                logger.debug("GPU cache cleared")
        except ImportError:
            pass
        logger.debug("Memory freed")

    @staticmethod
    def _recommend_context_length(profile: HardwareProfile) -> int:
        """Recommend an optimal context length based on available RAM.

        Args:
            profile: Hardware profile.

        Returns:
            Recommended context length in tokens.
        """
        if profile.ram_available_gb >= 48:
            return 8192
        elif profile.ram_available_gb >= 32:
            return 4096
        elif profile.ram_available_gb >= 16:
            return 2048
        return 1024

    @staticmethod
    def _recommend_batch_size(profile: HardwareProfile) -> int:
        """Recommend an optimal batch size.

        Args:
            profile: Hardware profile.

        Returns:
            Recommended batch size.
        """
        if profile.has_gpu:
            return 512
        return min(profile.cpu_cores * 64, 512)

    @staticmethod
    def _detect_platform() -> str:
        """Detect the OS platform."""
        import platform as pf
        system = pf.system().lower()
        if system == "linux":
            return "linux"
        elif system == "darwin":
            return "macos"
        elif system == "windows":
            return "windows"
        return system
