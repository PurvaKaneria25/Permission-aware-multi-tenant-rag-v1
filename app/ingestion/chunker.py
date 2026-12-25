"""
Text chunker: splits documents into overlapping fixed-size chunks.

Design decisions:
- Abstract interface so semantic chunkers (sentence-boundary, token-based)
  can be swapped in without touching the pipeline.
- Fixed-size character chunker is the default — predictable, no ML dependency.
- Overlap ensures context is not lost at chunk boundaries, which would cause
  retrieval gaps when a relevant sentence spans two chunks.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class TextChunk:
    """A single chunk of text with its position metadata."""

    index: int  # 0-based position in the document
    text: str  # The chunk content
    start: int  # Character offset in the original document
    end: int  # Character offset (exclusive) in the original document


class ChunkerInterface(ABC):
    """Abstract base for all chunker implementations."""

    @abstractmethod
    def split(self, text: str) -> list[TextChunk]:
        """Split text into a list of chunks."""
        ...


class FixedSizeChunker(ChunkerInterface):
    """
    Splits text by character count with a configurable overlap window.

    - chunk_size:    target characters per chunk (inclusive)
    - chunk_overlap: characters repeated between adjacent chunks
                     (ensures context continuity at boundaries)

    Security note: chunk size is bounded from above to prevent a single
    crafted document from producing one massive chunk that saturates the
    context window and crowds out other tenants' context in future queries.
    """

    MAX_CHUNK_SIZE = 8192  # Hard upper bound (characters)

    def __init__(self, chunk_size: int = 512, chunk_overlap: int = 64) -> None:
        if chunk_size <= 0:
            raise ValueError(f"chunk_size must be positive, got {chunk_size}")
        if chunk_overlap < 0:
            raise ValueError(f"chunk_overlap must be non-negative, got {chunk_overlap}")
        if chunk_overlap >= chunk_size:
            raise ValueError(
                f"chunk_overlap ({chunk_overlap}) must be less than chunk_size ({chunk_size})"
            )
        if chunk_size > self.MAX_CHUNK_SIZE:
            raise ValueError(f"chunk_size {chunk_size} exceeds safety limit {self.MAX_CHUNK_SIZE}")
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap

    def split(self, text: str) -> list[TextChunk]:
        """
        Splits text into overlapping fixed-size chunks.
        Returns an empty list for empty or whitespace-only input.
        """
        text = text.strip()
        if not text:
            return []

        chunks: list[TextChunk] = []
        step = self.chunk_size - self.chunk_overlap
        start = 0
        index = 0

        while start < len(text):
            end = min(start + self.chunk_size, len(text))
            chunk_text = text[start:end].strip()

            if chunk_text:  # skip chunks that are only whitespace
                chunks.append(
                    TextChunk(
                        index=index,
                        text=chunk_text,
                        start=start,
                        end=end,
                    )
                )
                index += 1

            if end >= len(text):
                break

            start += step

        return chunks
