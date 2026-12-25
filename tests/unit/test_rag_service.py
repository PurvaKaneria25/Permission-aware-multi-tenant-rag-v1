"""Unit tests for the end-to-end RAG service orchestrator."""

import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.auth.identity import IdentityContext
from app.llm.mock_provider import MockLLMProvider
from app.llm.prompt_builder import UNIFORM_NO_DATA_RESPONSE
from app.llm.rag_service import execute_rag_query
from app.retrieval.vector_search import RetrievedChunk


def make_identity() -> IdentityContext:
    return IdentityContext(
        tenant_id=uuid.uuid4(),
        user_id=uuid.uuid4(),
        roles=frozenset({"analyst"}),
        groups=frozenset({"finance"}),
    )


@pytest.mark.asyncio
async def test_rag_query_with_authorized_chunks() -> None:
    session = MagicMock()
    identity = make_identity()
    doc_id = uuid.uuid4()
    chunk_id = uuid.uuid4()

    mock_candidates = [
        RetrievedChunk(
            chunk_id=chunk_id,
            doc_id=doc_id,
            tenant_id=identity.tenant_id,
            text="Operating profit grew by 15%.",
            similarity_score=0.92,
            classification="internal",
            source="finance/report.md",
        )
    ]

    mock_search = AsyncMock(return_value=(mock_candidates, []))
    mock_log = AsyncMock()

    with (
        patch("app.llm.rag_service.search_chunks_with_probing", mock_search),
        patch("app.llm.rag_service.log_retrieval", mock_log),
    ):
        result = await execute_rag_query(
            session=session,
            identity=identity,
            query_text="What was the operating profit growth?",
            llm=MockLLMProvider(),
        )

    assert "Operating profit grew by 15%" in result.answer
    assert len(result.citations) == 1
    assert result.citations[0].chunk_id == chunk_id
    assert result.citations[0].doc_id == doc_id
    assert result.citations[0].source == "finance/report.md"

    # Verify audit log was written
    mock_log.assert_called_once()
    assert mock_log.call_args.kwargs["request_id"] == result.request_id


@pytest.mark.asyncio
async def test_rag_query_zero_authorized_chunks_uniform_privacy() -> None:
    session = MagicMock()
    identity = make_identity()
    denied_chunk = uuid.uuid4()

    # Zero authorized candidates, but 1 denied chunk (probing attempt!)
    mock_search = AsyncMock(return_value=([], [denied_chunk]))
    mock_log = AsyncMock()

    with (
        patch("app.llm.rag_service.search_chunks_with_probing", mock_search),
        patch("app.llm.rag_service.log_retrieval", mock_log),
    ):
        result = await execute_rag_query(
            session=session,
            identity=identity,
            query_text="Show me executive bonuses",
            llm=MockLLMProvider(),
        )

    # Privacy guarantee: uniform rejection, no existence leak
    assert result.answer == UNIFORM_NO_DATA_RESPONSE
    assert result.citations == []

    # Verify probing was logged in audit
    mock_log.assert_called_once()
    assert mock_log.call_args.kwargs["denied_chunk_ids"] == [denied_chunk]


@pytest.mark.asyncio
async def test_rag_query_empty_text_fails_closed() -> None:
    session = MagicMock()
    identity = make_identity()

    result = await execute_rag_query(
        session=session,
        identity=identity,
        query_text="   ",
        llm=MockLLMProvider(),
    )
    assert result.answer == UNIFORM_NO_DATA_RESPONSE
    assert result.citations == []
