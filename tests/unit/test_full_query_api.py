"""API tests for full RAG endpoint: POST /v1/query."""

import uuid
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient

from app.llm.prompt_builder import Citation
from app.llm.rag_service import RAGQueryResult


@pytest.mark.asyncio
async def test_full_query_requires_auth(async_client: AsyncClient) -> None:
    response = await async_client.post(
        "/v1/query",
        json={"query": "What is our Q3 revenue?"},
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_full_query_succeeds_with_auth(
    async_client: AsyncClient,
    valid_token: str,
    test_tenant_id: uuid.UUID,
) -> None:
    doc_id = uuid.uuid4()
    chunk_id = uuid.uuid4()
    mock_result = RAGQueryResult(
        request_id="req-rag-123",
        query="What is our Q3 revenue?",
        answer="Our Q3 revenue was $15M [1].",
        citations=[
            Citation(
                citation_index=1,
                chunk_id=chunk_id,
                doc_id=doc_id,
                source="finance/q3.md",
                snippet="Revenue was $15M...",
                classification="confidential",
            )
        ],
        model="mock-llm-v1",
    )

    with (
        patch(
            "app.api.v1.query.execute_rag_query", new_callable=AsyncMock, return_value=mock_result
        ),
        patch("app.api.deps.set_rls_context", new_callable=AsyncMock),
    ):
        headers = {"Authorization": f"Bearer {valid_token}"}
        response = await async_client.post(
            "/v1/query",
            json={"query": "What is our Q3 revenue?"},
            headers=headers,
        )

    assert response.status_code == 200
    data = response.json()
    assert data["request_id"] == "req-rag-123"
    assert "revenue was $15M" in data["answer"]
    assert len(data["citations"]) == 1
    assert data["citations"][0]["citation_index"] == 1
    assert data["citations"][0]["chunk_id"] == str(chunk_id)
    assert data["citations"][0]["source"] == "finance/q3.md"
    assert response.headers["X-Request-ID"] == "req-rag-123"


@pytest.mark.asyncio
async def test_full_query_rejects_empty_query(
    async_client: AsyncClient,
    valid_token: str,
) -> None:
    with patch("app.api.deps.set_rls_context", new_callable=AsyncMock):
        headers = {"Authorization": f"Bearer {valid_token}"}
        response = await async_client.post(
            "/v1/query",
            json={"query": ""},
            headers=headers,
        )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_full_query_ignores_client_supplied_tenant(
    async_client: AsyncClient,
    valid_token: str,
    test_tenant_id: uuid.UUID,
) -> None:
    mock_rag = AsyncMock(
        return_value=RAGQueryResult(
            request_id="req-tamper-check",
            query="test",
            answer="answer",
            citations=[],
            model="mock",
        )
    )

    with (
        patch("app.api.v1.query.execute_rag_query", mock_rag),
        patch("app.api.deps.set_rls_context", new_callable=AsyncMock),
    ):
        headers = {"Authorization": f"Bearer {valid_token}"}
        rogue_tenant = str(uuid.uuid4())
        response = await async_client.post(
            "/v1/query",
            json={
                "query": "probing with fake tenant",
                "tenant_id": rogue_tenant,
                "roles": ["admin"],
            },
            headers=headers,
        )

    assert response.status_code == 200
    call_identity = mock_rag.call_args.kwargs["identity"]
    # Verified identity MUST be the JWT tenant, NEVER rogue_tenant
    assert call_identity.tenant_id == test_tenant_id
    assert str(call_identity.tenant_id) != rogue_tenant
