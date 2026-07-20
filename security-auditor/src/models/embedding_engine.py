"""Local embedding engine using sentence-transformers.

Provides text embedding capabilities for semantic similarity search,
vulnerability clustering, and code understanding — all running locally
with no external API calls.
"""

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from dataclasses import dataclass, field
import numpy as np

from ..utils.logger import Logger

logger = Logger.get_logger("models")

try:
    from sentence_transformers import SentenceTransformer
    SENTENCE_TRANSFORMERS_AVAILABLE = True
except ImportError:
    SENTENCE_TRANSFORMERS_AVAILABLE = False
    logger.warning("sentence-transformers not installed. Embedding features disabled.")


@dataclass
class EmbeddingConfig:
    """Configuration for the embedding model."""

    model_name: str = "all-MiniLM-L6-v2"
    cache_dir: str = "models/embeddings/"
    device: str = "auto"  # auto, cpu, cuda, mps
    normalize_embeddings: bool = True
    max_sequence_length: int = 256


@dataclass
class EmbeddingResult:
    """Result of an embedding operation."""

    vector: np.ndarray
    dimension: int
    model_used: str
    normalized: bool


class EmbeddingEngine:
    """Local embedding engine for text similarity and semantic search.

    Features:
    - Loads local sentence-transformers models
    - Generates embeddings for text, code, and documents
    - Computes cosine similarity between embeddings
    - Caches embeddings to disk for reuse

    Usage:
        engine = EmbeddingEngine(config)
        engine.load()
        vec = engine.embed("SQL injection vulnerability in login")
        similarity = engine.similarity(vec1, vec2)
    """

    def __init__(self, config: Optional[EmbeddingConfig] = None) -> None:
        self._config = config or EmbeddingConfig()
        self._model = None
        self._dimension: int = 0
        self._embedding_cache: Dict[str, np.ndarray] = {}

    @property
    def is_loaded(self) -> bool:
        """Check if the embedding model is loaded."""
        return self._model is not None

    @property
    def dimension(self) -> int:
        """Get the embedding dimension."""
        return self._dimension

    def load(self) -> bool:
        """Load the embedding model into memory.

        Returns:
            True if loaded successfully, False otherwise.
        """
        if not SENTENCE_TRANSFORMERS_AVAILABLE:
            logger.error("sentence-transformers not available. Cannot load embeddings.")
            return False

        if self.is_loaded:
            return True

        try:
            model_path = self._resolve_model_path(self._config.model_name)
            logger.info(
                f"Loading embedding model: {self._config.model_name}",
                extra={"component": "embeddings"},
            )

            self._model = SentenceTransformer(
                model_name_or_path=model_path,
                device=self._resolve_device(),
                cache_folder=self._config.cache_dir,
            )

            self._dimension = self._model.get_sentence_embedding_dimension()
            logger.info(
                f"Embedding model loaded (dimension: {self._dimension})",
                extra={"component": "embeddings"},
            )
            return True

        except Exception as e:
            logger.error(f"Failed to load embedding model: {e}")
            return False

    def unload(self) -> None:
        """Unload the embedding model from memory."""
        self._model = None
        self._dimension = 0
        self._embedding_cache.clear()
        logger.info("Embedding model unloaded")

    def embed(
        self,
        text: str,
        use_cache: bool = True,
    ) -> Optional[EmbeddingResult]:
        """Generate an embedding vector for the given text.

        Args:
            text: Input text to embed.
            use_cache: Whether to check and store in cache.

        Returns:
            EmbeddingResult or None if embedding fails.
        """
        if not self.is_loaded:
            logger.error("Embedding model not loaded")
            return None

        cache_key = text.strip().lower()
        if use_cache and cache_key in self._embedding_cache:
            vector = self._embedding_cache[cache_key]
        else:
            try:
                vector = self._model.encode(  # type: ignore
                    text,
                    normalize_embeddings=self._config.normalize_embeddings,
                    show_progress_bar=False,
                )
                if use_cache:
                    self._embedding_cache[cache_key] = vector
            except Exception as e:
                logger.error(f"Embedding error: {e}")
                return None

        return EmbeddingResult(
            vector=vector,
            dimension=self._dimension,
            model_used=self._config.model_name,
            normalized=self._config.normalize_embeddings,
        )

    def embed_batch(
        self,
        texts: List[str],
        batch_size: int = 32,
        use_cache: bool = True,
    ) -> List[Optional[EmbeddingResult]]:
        """Generate embeddings for a batch of texts.

        Args:
            texts: List of input texts.
            batch_size: Batch size for processing.
            use_cache: Whether to use embedding cache.

        Returns:
            List of EmbeddingResult or None for each text.
        """
        if not self.is_loaded:
            logger.error("Embedding model not loaded")
            return [None] * len(texts)

        try:
            uncached_texts = []
            uncached_indices = []
            results: List[Optional[EmbeddingResult]] = [None] * len(texts)

            for i, text in enumerate(texts):
                cache_key = text.strip().lower()
                if use_cache and cache_key in self._embedding_cache:
                    vector = self._embedding_cache[cache_key]
                    results[i] = EmbeddingResult(
                        vector=vector,
                        dimension=self._dimension,
                        model_used=self._config.model_name,
                        normalized=self._config.normalize_embeddings,
                    )
                else:
                    uncached_texts.append(text)
                    uncached_indices.append(i)

            if uncached_texts:
                vectors = self._model.encode(  # type: ignore
                    uncached_texts,
                    batch_size=batch_size,
                    normalize_embeddings=self._config.normalize_embeddings,
                    show_progress_bar=False,
                )
                for idx, vec in zip(uncached_indices, vectors):
                    results[idx] = EmbeddingResult(
                        vector=vec,
                        dimension=self._dimension,
                        model_used=self._config.model_name,
                        normalized=self._config.normalize_embeddings,
                    )
                    if use_cache:
                        self._embedding_cache[uncached_texts[uncached_indices.index(idx)].strip().lower()] = vec

            return results

        except Exception as e:
            logger.error(f"Batch embedding error: {e}")
            return [None] * len(texts)

    @staticmethod
    def cosine_similarity(a: np.ndarray, b: np.ndarray) -> float:
        """Compute cosine similarity between two embedding vectors.

        Args:
            a: First embedding vector.
            b: Second embedding vector.

        Returns:
            Cosine similarity score (-1.0 to 1.0).
        """
        if a.ndim > 1:
            a = a.flatten()
        if b.ndim > 1:
            b = b.flatten()
        dot = np.dot(a, b)
        norm_a = np.linalg.norm(a)
        norm_b = np.linalg.norm(b)
        if norm_a == 0 or norm_b == 0:
            return 0.0
        return float(dot / (norm_a * norm_b))

    def find_similar(
        self,
        query: str,
        candidates: List[str],
        top_k: int = 5,
        threshold: float = 0.0,
    ) -> List[Tuple[str, float]]:
        """Find the most similar texts from a candidate list.

        Args:
            query: Query text.
            candidates: List of candidate texts.
            top_k: Number of top results to return.
            threshold: Minimum similarity threshold.

        Returns:
            List of (text, similarity_score) tuples sorted by score descending.
        """
        query_vec = self.embed(query)
        if query_vec is None:
            return []

        candidate_vecs = self.embed_batch(candidates)
        scored: List[Tuple[str, float]] = []

        for text, vec in zip(candidates, candidate_vecs):
            if vec is not None:
                sim = self.cosine_similarity(query_vec.vector, vec.vector)
                if sim >= threshold:
                    scored.append((text, sim))

        scored.sort(key=lambda x: x[1], reverse=True)
        return scored[:top_k]

    def clear_cache(self) -> None:
        """Clear the embedding cache."""
        self._embedding_cache.clear()

    def _resolve_model_path(self, model_name: str) -> str:
        """Resolve the model path for loading.

        Checks local cache first, falls back to Hugging Face model name.

        Args:
            model_name: Model name or path.

        Returns:
            Resolved model path.
        """
        cache_dir = Path(self._config.cache_dir)
        local_path = cache_dir / model_name
        if local_path.exists():
            return str(local_path)
        return model_name

    def _resolve_device(self) -> str:
        """Resolve the best available device for inference.

        Returns:
            Device string: cuda, mps, or cpu.
        """
        if self._config.device != "auto":
            return self._config.device
        try:
            import torch
            if torch.cuda.is_available():
                return "cuda"
            if hasattr(torch.backends, "mps") and torch.backends.mps.is_available():
                return "mps"
        except ImportError:
            pass
        return "cpu"
