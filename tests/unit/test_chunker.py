"""Unit tests for FixedSizeChunker."""

import pytest

from app.ingestion.chunker import FixedSizeChunker, TextChunk


def test_basic_split_produces_chunks() -> None:
    chunker = FixedSizeChunker(chunk_size=10, chunk_overlap=2)
    text = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    chunks = chunker.split(text)
    assert len(chunks) > 0
    assert all(isinstance(c, TextChunk) for c in chunks)


def test_chunk_indices_are_sequential() -> None:
    chunker = FixedSizeChunker(chunk_size=10, chunk_overlap=2)
    chunks = chunker.split("A" * 50)
    for i, chunk in enumerate(chunks):
        assert chunk.index == i


def test_chunk_size_not_exceeded() -> None:
    chunk_size = 20
    chunker = FixedSizeChunker(chunk_size=chunk_size, chunk_overlap=5)
    text = "X" * 200
    for chunk in chunker.split(text):
        assert len(chunk.text) <= chunk_size


def test_overlap_causes_repeated_content() -> None:
    # With overlap=5 and chunk_size=10, adjacent chunks share 5 characters
    chunker = FixedSizeChunker(chunk_size=10, chunk_overlap=5)
    text = "0123456789ABCDEF"  # 16 chars
    chunks = chunker.split(text)
    assert len(chunks) >= 2
    # The tail of chunk[0] should appear at the start of chunk[1]
    tail = chunks[0].text[-5:]
    assert chunks[1].text.startswith(tail)


def test_empty_string_returns_no_chunks() -> None:
    chunker = FixedSizeChunker(chunk_size=100, chunk_overlap=10)
    assert chunker.split("") == []
    assert chunker.split("   ") == []


def test_short_text_produces_single_chunk() -> None:
    chunker = FixedSizeChunker(chunk_size=500, chunk_overlap=50)
    text = "Short text."
    chunks = chunker.split(text)
    assert len(chunks) == 1
    assert chunks[0].text == text
    assert chunks[0].index == 0


def test_all_text_covered_by_chunks() -> None:
    """Every character of the original text must appear in at least one chunk."""
    chunker = FixedSizeChunker(chunk_size=15, chunk_overlap=3)
    original = "The quick brown fox jumps over the lazy dog"
    chunks = chunker.split(original)
    # Rebuild from non-overlapping first chunk + step-sized slices
    covered = set()
    for chunk in chunks:
        covered.update(range(chunk.start, chunk.end))
    for i in range(len(original)):
        assert i in covered, f"Character at index {i} was not covered by any chunk"


def test_invalid_overlap_raises() -> None:
    with pytest.raises(ValueError, match="chunk_overlap.*less than chunk_size"):
        FixedSizeChunker(chunk_size=10, chunk_overlap=10)


def test_negative_overlap_raises() -> None:
    with pytest.raises(ValueError, match="non-negative"):
        FixedSizeChunker(chunk_size=10, chunk_overlap=-1)


def test_zero_chunk_size_raises() -> None:
    with pytest.raises(ValueError, match="positive"):
        FixedSizeChunker(chunk_size=0, chunk_overlap=0)


def test_chunk_size_safety_limit() -> None:
    with pytest.raises(ValueError, match="safety limit"):
        FixedSizeChunker(chunk_size=9999, chunk_overlap=10)
