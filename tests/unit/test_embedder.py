"""Unit tests for MockEmbedder."""

import math

import pytest

from app.ingestion.embedder import MockEmbedder


def test_dimension_property() -> None:
    embedder = MockEmbedder(dim=384)
    assert embedder.dimension == 384


@pytest.mark.asyncio
async def test_embed_batch_returns_correct_count() -> None:
    embedder = MockEmbedder(dim=16)
    texts = ["Hello world", "Goodbye world", "Python is great"]
    result = await embedder.embed_batch(texts)
    assert len(result) == len(texts)


@pytest.mark.asyncio
async def test_embed_batch_correct_dimension() -> None:
    dim = 64
    embedder = MockEmbedder(dim=dim)
    result = await embedder.embed_batch(["any text"])
    assert len(result[0]) == dim


@pytest.mark.asyncio
async def test_embedding_is_deterministic() -> None:
    """Same text must always produce identical vectors."""
    embedder = MockEmbedder(dim=32)
    text = "deterministic test input"
    vec1 = await embedder.embed(text)
    vec2 = await embedder.embed(text)
    assert vec1 == vec2


@pytest.mark.asyncio
async def test_different_texts_produce_different_vectors() -> None:
    embedder = MockEmbedder(dim=64)
    vec1 = await embedder.embed("document about finance")
    vec2 = await embedder.embed("document about healthcare")
    # Vectors should differ (hash collision is negligible)
    assert vec1 != vec2


@pytest.mark.asyncio
async def test_embedding_is_unit_norm() -> None:
    """All vectors must be unit-length (required for cosine similarity to be valid)."""
    embedder = MockEmbedder(dim=128)
    texts = ["alpha", "beta", "gamma delta epsilon"]
    vectors = await embedder.embed_batch(texts)
    for vec in vectors:
        magnitude = math.sqrt(sum(v * v for v in vec))
        assert abs(magnitude - 1.0) < 1e-6, f"Vector not unit norm: {magnitude}"
