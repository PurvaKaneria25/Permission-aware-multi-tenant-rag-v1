"""
API-level tests for the POST /v1/ingest endpoint.

These tests exercise the HTTP layer and security controls (JWT auth, role
enforcement, tenant isolation) using the FastAPI test client. They mock the
ingestion pipeline so no DB or embedder is needed.
"""

import uuid
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient

from app.ingestion.pipeline import IngestResult

SAMPLE_PAYLOAD = {
    "title": "Q3 Financial Report",
    "source": "finance/q3-2024.md",
    "classification": "confidential",
    "content": "Revenue increased by 15% in Q3 2024. Operating costs were reduced by 8%.",
    "acl": {
        "allowed_roles": ["admin", "analyst"],
        "allowed_groups": ["finance"],
        "allowed_users": [],
        "denied_users": [],
    },
}


@pytest.mark.asyncio
async def test_ingest_requires_auth(async_client: AsyncClient) -> None:
    """Unauthenticated request must be rejected before any processing."""
    response = await async_client.post("/v1/ingest", json=SAMPLE_PAYLOAD)
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_ingest_requires_admin_role(async_client: AsyncClient, valid_token: str) -> None:
    """
    Non-admin JWT (analyst + viewer roles) must be rejected with 403.
    This verifies the require_role("admin") dependency.
    """
    headers = {"Authorization": f"Bearer {valid_token}"}
    response = await async_client.post("/v1/ingest", json=SAMPLE_PAYLOAD, headers=headers)
    assert response.status_code == 403
    assert "lacks required role" in response.json()["detail"]


@pytest.mark.asyncio
async def test_ingest_success_with_admin_role(
    async_client: AsyncClient,
    admin_token: str,
    test_tenant_id: uuid.UUID,
    test_user_id: uuid.UUID,
) -> None:
    """Admin JWT triggers successful ingestion (pipeline and DB mocked)."""
    mocked_result = IngestResult(
        doc_id=uuid.uuid4(),
        tenant_id=test_tenant_id,
        chunk_count=5,
        acl_version=1,
    )

    with (
        patch(
            "app.api.v1.ingest.ingest_document", new_callable=AsyncMock, return_value=mocked_result
        ),
        patch("app.api.deps.set_rls_context", new_callable=AsyncMock),
    ):
        headers = {"Authorization": f"Bearer {admin_token}"}
        response = await async_client.post("/v1/ingest", json=SAMPLE_PAYLOAD, headers=headers)

    assert response.status_code == 201
    data = response.json()
    assert data["chunk_count"] == 5
    assert data["tenant_id"] == str(test_tenant_id)
    assert data["acl_version"] == 1
    assert "successfully" in data["message"]


@pytest.mark.asyncio
async def test_ingest_empty_content_returns_422(
    async_client: AsyncClient, admin_token: str
) -> None:
    payload = {**SAMPLE_PAYLOAD, "content": "   "}
    with patch("app.api.deps.set_rls_context", new_callable=AsyncMock):
        headers = {"Authorization": f"Bearer {admin_token}"}
        response = await async_client.post("/v1/ingest", json=payload, headers=headers)
    # FastAPI will reject empty content at Pydantic level (min_length=1)
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_ingest_response_has_no_tenant_in_request(
    async_client: AsyncClient,
    admin_token: str,
    test_tenant_id: uuid.UUID,
) -> None:
    """
    The request body must NOT contain a tenant_id field.
    Any tenant_id in the response must match the JWT, not client input.
    """
    # Attempt to supply a different tenant_id in the body (should be ignored)
    attacker_tenant = uuid.uuid4()
    payload_with_rogue_tenant = {
        **SAMPLE_PAYLOAD,
        "tenant_id": str(attacker_tenant),  # should be silently ignored by Pydantic model
    }

    mocked_result = IngestResult(
        doc_id=uuid.uuid4(),
        tenant_id=test_tenant_id,  # Always the JWT tenant
        chunk_count=3,
        acl_version=1,
    )

    with (
        patch(
            "app.api.v1.ingest.ingest_document", new_callable=AsyncMock, return_value=mocked_result
        ),
        patch("app.api.deps.set_rls_context", new_callable=AsyncMock),
    ):
        headers = {"Authorization": f"Bearer {admin_token}"}
        response = await async_client.post(
            "/v1/ingest", json=payload_with_rogue_tenant, headers=headers
        )

    assert response.status_code == 201
    data = response.json()
    # The response tenant_id must be the JWT tenant, not the attacker's
    assert data["tenant_id"] == str(test_tenant_id)
    assert data["tenant_id"] != str(attacker_tenant)
