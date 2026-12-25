"""API tests for POST /v1/retrieval/search."""

import uuid
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient

from app.retrieval.vector_search import RetrievedChunk


@pytest.mark.asyncio
async def test_retrieval_search_requires_auth(async_client: AsyncClient) -> None:
    response = await async_client.post(
        "/v1/retrieval/search",
        json={"query": "test query"},
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_retrieval_search_succeeds_with_auth(
    async_client: AsyncClient,
    valid_token: str,
    test_tenant_id: uuid.UUID,
) -> None:
    mock_candidates = [
        RetrievedChunk(
            chunk_id=uuid.uuid4(),
            doc_id=uuid.uuid4(),
            tenant_id=test_tenant_id,
            text="Financial report text excerpt.",
            similarity_score=0.9123,
            classification="internal",
            source="finance/q3.md",
        )
    ]

    with (
        patch(
            "app.api.v1.query.search_chunks_with_probing",
            new_callable=AsyncMock,
            return_value=(mock_candidates, []),
        ),
        patch("app.api.v1.query.log_retrieval", new_callable=AsyncMock),
        patch("app.api.deps.set_rls_context", new_callable=AsyncMock),
    ):
        headers = {"Authorization": f"Bearer {valid_token}"}
        response = await async_client.post(
            "/v1/retrieval/search",
            json={"query": "financial report", "top_k": 3},
            headers=headers,
        )

    assert response.status_code == 200
    data = response.json()
    assert "request_id" in data
    assert data["query"] == "financial report"
    assert data["count"] == 1
    assert len(data["results"]) == 1
    item = data["results"][0]
    assert item["text"] == "Financial report text excerpt."
    assert item["similarity_score"] == 0.9123
    assert item["classification"] == "internal"
    assert item["source"] == "finance/q3.md"
    # Verify no internal ACL arrays are leaked in the client response
    assert "allowed_roles" not in item
    assert "allowed_groups" not in item
    assert "denied_users" not in item


@pytest.mark.asyncio
async def test_retrieval_search_rejects_empty_query(
    async_client: AsyncClient,
    valid_token: str,
) -> None:
    with patch("app.api.deps.set_rls_context", new_callable=AsyncMock):
        headers = {"Authorization": f"Bearer {valid_token}"}
        response = await async_client.post(
            "/v1/retrieval/search",
            json={"query": ""},
            headers=headers,
        )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_client_cannot_supply_tenant_or_roles(
    async_client: AsyncClient,
    valid_token: str,
    test_tenant_id: uuid.UUID,
) -> None:
    """Even if an attacker passes tenant_id or roles in JSON, search_chunks only gets JWT identity."""
    mock_search = AsyncMock(return_value=([], []))

    with (
        patch("app.api.v1.query.search_chunks_with_probing", mock_search),
        patch("app.api.v1.query.log_retrieval", new_callable=AsyncMock),
        patch("app.api.deps.set_rls_context", new_callable=AsyncMock),
    ):
        headers = {"Authorization": f"Bearer {valid_token}"}
        rogue_tenant = str(uuid.uuid4())
        response = await async_client.post(
            "/v1/retrieval/search",
            json={
                "query": "probing for secrets",
                "tenant_id": rogue_tenant,
                "roles": ["super_admin"],
            },
            headers=headers,
        )

    assert response.status_code == 200
    # Inspect arguments passed to search_chunks
    call_identity = mock_search.call_args.kwargs["identity"]
    # Verified identity tenant must be the JWT tenant, NOT rogue_tenant
    assert call_identity.tenant_id == test_tenant_id
    assert str(call_identity.tenant_id) != rogue_tenant
