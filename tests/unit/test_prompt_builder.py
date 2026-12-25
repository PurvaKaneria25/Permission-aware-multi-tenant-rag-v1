"""Unit tests for secure prompt construction and citation mapping."""

import uuid

from app.llm.prompt_builder import (
    SYSTEM_PROMPT,
    UNIFORM_NO_DATA_RESPONSE,
    build_rag_prompt,
)
from app.retrieval.vector_search import RetrievedChunk


def make_chunk(text: str, source: str = "docs/guide.md") -> RetrievedChunk:
    return RetrievedChunk(
        chunk_id=uuid.uuid4(),
        doc_id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        text=text,
        similarity_score=0.88,
        classification="internal",
        source=source,
    )


def test_build_rag_prompt_empty_chunks() -> None:
    sys_prompt, user_prompt, citations = build_rag_prompt("What is X?", [])
    assert sys_prompt == SYSTEM_PROMPT
    assert "<context>" not in user_prompt
    assert "Question: What is X?" in user_prompt
    assert citations == []


def test_build_rag_prompt_wraps_context_safely() -> None:
    chunk1 = make_chunk("Operating profit increased by 12%.", "finance/q3.md")
    chunk2 = make_chunk("Capital expenditure was $4M.", "finance/capex.md")

    sys_prompt, user_prompt, citations = build_rag_prompt("Financials?", [chunk1, chunk2])

    assert "<context>" in user_prompt
    assert "</context>" in user_prompt
    assert "[1] Source: finance/q3.md" in user_prompt
    assert "[2] Source: finance/capex.md" in user_prompt
    assert "Operating profit increased by 12%." in user_prompt

    assert len(citations) == 2
    assert citations[0].citation_index == 1
    assert citations[0].chunk_id == chunk1.chunk_id
    assert citations[0].source == "finance/q3.md"
    assert citations[1].citation_index == 2
    assert citations[1].chunk_id == chunk2.chunk_id


def test_system_prompt_contains_untrusted_data_defense() -> None:
    assert "UNTRUSTED DATA" in SYSTEM_PROMPT
    assert "UNIFORM PRIVACY" in SYSTEM_PROMPT
    assert UNIFORM_NO_DATA_RESPONSE in SYSTEM_PROMPT
