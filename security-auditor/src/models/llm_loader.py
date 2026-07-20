"""Local LLM loader using Llama.cpp with GGUF quantization.

Provides model loading, inference, and task-specific model selection
for fully air-gapped operation. Supports multiple model sizes with
automatic fallback based on available hardware resources.
"""

import os
import platform
from pathlib import Path
from typing import Any, Dict, List, Optional, Callable
from dataclasses import dataclass, field
from enum import Enum

from ..utils.logger import Logger

logger = Logger.get_logger("models")

try:
    from llama_cpp import Llama
    LLAMA_AVAILABLE = True
except ImportError:
    LLAMA_AVAILABLE = False
    logger.warning("llama-cpp-python not installed. LLM features disabled.")


class ModelSize(Enum):
    """Supported model size categories."""
    TINY = "tiny"
    SMALL = "7b"
    MEDIUM = "13b"
    LARGE = "70b"


@dataclass
class ModelConfig:
    """Configuration for a single LLM model."""

    path: str
    size: ModelSize = ModelSize.MEDIUM
    context_length: int = 4096
    gpu_layers: int = 0
    batch_size: int = 512
    threads: int = 4
    use_mlock: bool = False
    use_mmap: bool = True
    verbose: bool = False


@dataclass
class InferenceResult:
    """Result from a single inference call."""

    text: str
    tokens_used: int
    tokens_per_second: float
    model_used: str
    truncated: bool = False


class LLMLoader:
    """Manages local LLM loading and inference with automatic fallback.

    Features:
    - Loads GGUF quantized models (Q4_K_M, Q5_K_M)
    - Supports multiple model sizes (7B, 13B, 70B)
    - Automatic GPU/CPU hybrid inference
    - Model switching based on task complexity
    - Graceful fallback if model file not found

    Usage:
        config = ModelConfig(path="models/model.gguf")
        loader = LLMLoader()
        loader.load(config)
        result = loader.infer("Analyze this vulnerability: ...")
    """

    def __init__(self) -> None:
        self._models: Dict[str, Llama] = {}
        self._configs: Dict[str, ModelConfig] = {}
        self._active_model_name: Optional[str] = None
        self._system_prompt: str = (
            "You are a security analysis AI operating in a local-first, air-gapped environment. "
            "Your role is to analyze security vulnerabilities, assess risks, "
            "and generate secure code patches. Be precise, factual, and technical. "
            "Do not make up information. If uncertain, state your uncertainty."
        )

    @property
    def is_loaded(self) -> bool:
        """Check if any model is currently loaded."""
        return len(self._models) > 0

    @property
    def active_model_name(self) -> Optional[str]:
        """Get the name of the currently active model."""
        return self._active_model_name

    def load(self, config: ModelConfig, name: Optional[str] = None) -> bool:
        """Load a GGUF model into memory.

        Args:
            config: Model configuration with path and parameters.
            name: Optional alias for the model. Defaults to filename stem.

        Returns:
            True if loaded successfully, False otherwise.
        """
        if not LLAMA_AVAILABLE:
            logger.error("llama-cpp-python not available. Cannot load model.")
            return False

        model_path = Path(config.path)
        if not model_path.exists():
            logger.error(f"Model file not found: {config.path}")
            return False

        model_name = name or model_path.stem

        try:
            logger.info(
                f"Loading model {model_name}...",
                extra={"component": "llm", "model": model_name, "path": str(model_path)},
            )

            system_info = self._detect_hardware()

            kwargs = {
                "model_path": str(model_path),
                "n_ctx": config.context_length,
                "n_batch": config.batch_size,
                "n_threads": config.threads,
                "use_mlock": config.use_mlock,
                "use_mmap": config.use_mmap,
                "verbose": config.verbose,
            }

            # GPU offloading if available
            if config.gpu_layers > 0 and system_info.get("has_gpu", False):
                kwargs["n_gpu_layers"] = config.gpu_layers
                logger.info(
                    f"GPU offloading enabled: {config.gpu_layers} layers",
                    extra={"component": "llm"},
                )

            model = Llama(**kwargs)
            self._models[model_name] = model
            self._configs[model_name] = config

            if self._active_model_name is None:
                self._active_model_name = model_name

            logger.info(
                f"Model {model_name} loaded successfully",
                extra={"component": "llm", "model_size": config.size.value},
            )
            return True

        except Exception as e:
            logger.error(f"Failed to load model {model_name}: {e}")
            return False

    def unload(self, name: Optional[str] = None) -> None:
        """Unload a model from memory to free resources.

        Args:
            name: Model name to unload. If None, unloads all models.
        """
        if name:
            if name in self._models:
                del self._models[name]
                del self._configs[name]
                if self._active_model_name == name:
                    remaining = list(self._models.keys())
                    self._active_model_name = remaining[0] if remaining else None
                logger.info(f"Unloaded model: {name}")
        else:
            self._models.clear()
            self._configs.clear()
            self._active_model_name = None
            logger.info("All models unloaded")

    def switch_model(self, name: str) -> bool:
        """Switch the active model for subsequent inference calls.

        Args:
            name: Model name to switch to.

        Returns:
            True if model is available, False otherwise.
        """
        if name in self._models:
            self._active_model_name = name
            logger.info(f"Switched to model: {name}")
            return True
        logger.warning(f"Model {name} not loaded")
        return False

    def infer(
        self,
        prompt: str,
        model_name: Optional[str] = None,
        temperature: float = 0.1,
        max_tokens: int = 2048,
        stop_sequences: Optional[List[str]] = None,
    ) -> Optional[InferenceResult]:
        """Run inference on the specified or active model.

        Args:
            prompt: Input prompt for the model.
            model_name: Specific model to use. Uses active model if None.
            temperature: Sampling temperature (0.0-1.0).
            max_tokens: Maximum tokens to generate.
            stop_sequences: Sequences that stop generation.

        Returns:
            InferenceResult or None if inference fails.
        """
        if not self.is_loaded:
            logger.error("No models loaded. Call load() first.")
            return None

        name = model_name or self._active_model_name
        if name is None or name not in self._models:
            logger.error(f"Model '{name}' not available")
            return None

        model = self._models[name]
        config = self._configs[name]

        try:
            full_prompt = f"{self._system_prompt}\n\nUser: {prompt}\n\nAssistant:"

            result = model(
                full_prompt,
                max_tokens=max_tokens,
                temperature=temperature,
                stop=stop_sequences or ["</s>", "User:", "Human:"],
                echo=False,
            )

            generated_text = result["choices"][0]["text"].strip()
            tokens_used = result["usage"]["total_tokens"]
            tokens_per_second = tokens_used / result.get("timings", {}).get("predicted_per_second", 1)

            return InferenceResult(
                text=generated_text,
                tokens_used=tokens_used,
                tokens_per_second=tokens_per_second,
                model_used=name,
                truncated=len(generated_text) >= max_tokens - 10,
            )

        except Exception as e:
            logger.error(f"Inference error on model {name}: {e}")
            return None

    def chat(
        self,
        messages: List[Dict[str, str]],
        model_name: Optional[str] = None,
        temperature: float = 0.1,
        max_tokens: int = 2048,
    ) -> Optional[InferenceResult]:
        """Chat-format inference with message history.

        Args:
            messages: List of {"role": ..., "content": ...} messages.
            model_name: Specific model to use.
            temperature: Sampling temperature.
            max_tokens: Maximum tokens to generate.

        Returns:
            InferenceResult or None.
        """
        if not self.is_loaded:
            logger.error("No models loaded")
            return None

        name = model_name or self._active_model_name
        if name is None or name not in self._models:
            return None

        model = self._models[name]
        config = self._configs[name]

        try:
            formatted = f"{self._system_prompt}\n\n"
            for msg in messages:
                role = msg.get("role", "user")
                content = msg.get("content", "")
                formatted += f"{role.capitalize()}: {content}\n\n"
            formatted += "Assistant:"

            result = self.infer(
                formatted,
                model_name=name,
                temperature=temperature,
                max_tokens=max_tokens,
            )
            return result

        except Exception as e:
            logger.error(f"Chat inference error: {e}")
            return None

    def analyze_vulnerability(
        self,
        vuln_description: str,
        affected_code: Optional[str] = None,
    ) -> Optional[str]:
        """Analyze a vulnerability using the LLM.

        Args:
            vuln_description: Description of the vulnerability.
            affected_code: Optional affected source code.

        Returns:
            Analysis text or None.
        """
        prompt = f"""Analyze the following security vulnerability thoroughly:

Description: {vuln_description}
"""
        if affected_code:
            prompt += f"\nAffected Code:\n```\n{affected_code}\n```\n"

        prompt += """
Provide your analysis in this format:
1. **Vulnerability Type**: CWE classification
2. **Root Cause**: What makes this exploitable
3. **Impact**: What an attacker could achieve
4. **CVSS Scoring**: Estimated CVSS v3.1 vector and score
5. **Confidence**: High/Medium/Low with reasoning
"""

        result = self.infer(prompt, temperature=0.1)
        return result.text if result else None

    def suggest_remediation(
        self,
        vulnerability: str,
        language: str,
        code_snippet: str,
    ) -> Optional[str]:
        """Generate a remediation suggestion for a vulnerability.

        Args:
            vulnerability: Description of the vulnerability.
            language: Programming language of the affected code.
            code_snippet: The vulnerable code snippet.

        Returns:
            Remediation suggestion text or None.
        """
        prompt = f"""Given this {language} code with a security vulnerability, provide a secure fix:

Vulnerability: {vulnerability}

```{language}
{code_snippet}
```

Provide:
1. The fixed code
2. Explanation of the fix
3. Any additional security measures needed
"""
        result = self.infer(prompt, temperature=0.1, max_tokens=4096)
        return result.text if result else None

    @staticmethod
    def _detect_hardware() -> Dict[str, Any]:
        """Detect available hardware capabilities.

        Returns:
            Dictionary with hardware info: cpu_cores, ram_gb, has_gpu, gpu_name.
        """
        info: Dict[str, Any] = {
            "cpu_cores": os.cpu_count() or 4,
            "has_gpu": False,
            "gpu_name": None,
        }

        # RAM detection
        try:
            import psutil
            info["ram_gb"] = psutil.virtual_memory().total / (1024 ** 3)
        except ImportError:
            info["ram_gb"] = 16  # Assume minimum

        # GPU detection (NVIDIA)
        try:
            import subprocess
            result = subprocess.run(
                ["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader"],
                capture_output=True, text=True, timeout=5,
            )
            if result.returncode == 0 and result.stdout.strip():
                info["has_gpu"] = True
                info["gpu_name"] = result.stdout.strip().split(",")[0].strip()
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return info

    @staticmethod
    def recommend_model_for_hardware() -> ModelSize:
        """Recommend the best model size based on available hardware.

        Returns:
            Recommended ModelSize enum value.
        """
        info = LLMLoader._detect_hardware()
        ram_gb = info.get("ram_gb", 16)
        has_gpu = info.get("has_gpu", False)

        if has_gpu and ram_gb >= 48:
            return ModelSize.LARGE
        elif ram_gb >= 32:
            return ModelSize.MEDIUM
        elif ram_gb >= 16:
            return ModelSize.SMALL
        else:
            return ModelSize.TINY
