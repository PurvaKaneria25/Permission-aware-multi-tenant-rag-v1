"""Unit tests for vector_search logic."""

import uuid
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.auth.identity import IdentityContext
from app.db.models.chunk import Chunk
from app.ingestion.embedder import MockEmbedder
from app.retrieval.vector_search import search_chunks


def make_identity() -> IdentityContext:
    return IdentityContext(
        tenant_id=uuid.uuid4(),
        user_id=uuid.uuid4(),
        roles=frozenset({"analyst"}),
        groups=frozenset({"finance"}),
    )


def make_fake_chunk(doc_id: uuid.UUID, tenant_id: uuid.UUID, text: str) -> Chunk:
    chunk = MagicMock(spec=Chunk)
    chunk.id = uuid.uuid4()
    chunk.doc_id = doc_id
    chunk.tenant_id = tenant_id
    chunk.text = text
    chunk.classification = "internal"
    chunk.source = "finance/report.md"
    return chunk


@pytest.mark.asyncio
async def test_search_chunks_empty_query_returns_empty() -> None:
    session = MagicMock()
    identity = make_identity()
    result = await search_chunks(session=session, identity=identity, query_text="   ")
    assert result == []
    session.execute.assert_not_called()


@pytest.mark.asyncio
async def test_search_chunks_executes_query_with_limit() -> None:
    identity = make_identity()
    fake_chunk = make_fake_chunk(uuid.uuid4(), identity.tenant_id, "Sample text")

    mock_result = MagicMock()
    mock_result.all.return_value = [(fake_chunk, 0.88)]

    session = MagicMock()
    session.execute = AsyncMock(return_value=mock_result)

    embedder = MockEmbedder(dim=8)
    results = await search_chunks(
        session=session,
        identity=identity,
        query_text="budget report",
        top_k=3,
        use_cache=False,
        embedder=embedder,
    )

    assert len(results) == 1
    assert results[0].text == "Sample text"
    assert results[0].similarity_score == 0.88
    assert results[0].tenant_id == identity.tenant_id
    session.execute.assert_called_once()


@pytest.mark.asyncio
async def test_search_chunks_applies_score_threshold() -> None:
    identity = make_identity()
    chunk1 = make_fake_chunk(uuid.uuid4(), identity.tenant_id, "Highly relevant")
    chunk2 = make_fake_chunk(uuid.uuid4(), identity.tenant_id, "Low relevance")

    mock_result = MagicMock()
    mock_result.all.return_value = [
        (chunk1, 0.92),
        (chunk2, 0.45),
    ]

    session = MagicMock()
    session.execute = AsyncMock(return_value=mock_result)

    embedder = MockEmbedder(dim=8)
    results = await search_chunks(
        session=session,
        identity=identity,
        query_text="strategy",
        score_threshold=0.70,
        use_cache=False,
        embedder=embedder,
    )

    # Only chunk1 (0.92 >= 0.70) should be included
    assert len(results) == 1
    assert results[0].text == "Highly relevant"


@pytest.mark.asyncio
async def test_search_chunks_uses_cache() -> None:
    session = MagicMock()
    identity = make_identity()
    embedder = MockEmbedder(dim=8)

    # Pre-populate cache directly with mock candidates
    from app.retrieval.cache import retrieval_cache
    from app.retrieval.vector_search import RetrievedChunk

    cached_chunk = RetrievedChunk(
        chunk_id=uuid.uuid4(),
        doc_id=uuid.uuid4(),
        tenant_id=identity.tenant_id,
        text="Cached response text",
        similarity_score=0.95,
        classification="internal",
        source="cache/doc.md",
    )
    retrieval_cache.set(identity, "cached query", [cached_chunk])

    # Search should return cached result without hitting DB session
    results = await search_chunks(
        session=session,
        identity=identity,
        query_text="cached query",
        use_cache=True,
        embedder=embedder,
    )

    assert len(results) == 1
    assert results[0].text == "Cached response text"
    session.execute.assert_not_called()
