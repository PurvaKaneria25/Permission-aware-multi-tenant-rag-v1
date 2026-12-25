"""
Embedding interface: provider-agnostic abstraction over embedding models.

Design decisions:
- Abstract base class (EmbedderInterface) decouples ingestion from any
  specific provider (OpenAI, Cohere, local models).
- MockEmbedder generates deterministic unit vectors from text hashes —
  same input always produces the same vector, making tests reproducible
  without any external API call.
- Batch embedding is the primary interface (list[str] → list[list[float]])
  to allow efficient batched API calls in production.

Security note:
- Embeddings themselves are not sensitive, but the text used to generate
  them is. The embedder must NEVER log, cache, or persist the raw chunk
  text beyond what the pipeline explicitly writes to the DB.
"""

import hashlib
import math
import random
from abc import ABC, abstractmethod


class EmbedderInterface(ABC):
    """Abstract base for all embedding providers."""

    @property
    @abstractmethod
    def dimension(self) -> int:
        """The dimensionality of the output vectors."""
        ...

    @abstractmethod
    async def embed_batch(self, texts: list[str]) -> list[list[float]]:
        """
        Embed a batch of texts.
        Returns a list of float vectors, one per input text.
        Raises EmbeddingError on provider failure.
        """
        ...

    async def embed(self, text: str) -> list[float]:
        """Convenience method to embed a single text."""
        results = await self.embed_batch([text])
        return results[0]


class EmbeddingError(Exception):
    """Raised when the embedding provider fails."""


class MockEmbedder(EmbedderInterface):
    """
    Deterministic embedder for tests and local development.

    Generates a unit vector seeded by the SHA-256 hash of the input text.
    Guarantees:
        - Same text → same vector (deterministic, reproducible tests)
        - Different texts → different vectors (hash collision is negligible)
        - Unit norm (cosine similarity is well-defined)
        - No external API calls or network I/O
    """

    def __init__(self, dim: int = 1536) -> None:
        self._dim = dim

    @property
    def dimension(self) -> int:
        return self._dim

    async def embed_batch(self, texts: list[str]) -> list[list[float]]:
        return [self._hash_to_unit_vector(text) for text in texts]

    def _hash_to_unit_vector(self, text: str) -> list[float]:
        """Deterministic unit vector derived from text's SHA-256 hash."""
        # Use the hash as a reproducible RNG seed
        digest = hashlib.sha256(text.encode("utf-8")).digest()
        seed = int.from_bytes(digest, "big")
        rng = random.Random(seed)

        # Draw from a standard normal distribution → uniform direction on unit sphere
        raw = [rng.gauss(0.0, 1.0) for _ in range(self._dim)]
        magnitude = math.sqrt(sum(v * v for v in raw))

        # Guard against the astronomically unlikely zero vector
        if magnitude == 0.0:
            raw[0] = 1.0
            magnitude = 1.0

        return [v / magnitude for v in raw]


def get_embedder() -> EmbedderInterface:
    """
    Factory that returns the configured embedder based on settings.
    Import here to avoid circular imports.
    """
    from app.config import settings

    if settings.EMBEDDING_PROVIDER == "mock":
        return MockEmbedder(dim=settings.EMBEDDING_DIM)

    if settings.EMBEDDING_PROVIDER == "openai":
        # Stub — wired up in Step 5 (LLM integration)
        raise NotImplementedError(
            "OpenAI embedder not yet implemented. Set EMBEDDING_PROVIDER=mock"
        )

    raise ValueError(f"Unknown embedding provider: {settings.EMBEDDING_PROVIDER!r}")
