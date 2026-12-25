"""API tests for audit endpoints: /v1/audit/*."""

import uuid
from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient

from app.audit.verifier import ChainVerificationResult
from app.db.models.audit import AuditRecord


def make_mock_record(
    tenant_id: uuid.UUID,
    user_id: uuid.UUID,
    doc_id: uuid.UUID,
    denied: bool = False,
) -> AuditRecord:
    rec = AuditRecord(
        sequence_number=1,
        timestamp=datetime.now(UTC),
        request_id="req-test-1",
        tenant_id=tenant_id,
        user_id=user_id,
        roles_snapshot=["admin"],
        groups_snapshot=[],
        query_text="sensitive audit query",
        query_hash="a" * 64,
        filter_applied={"tenant_id": str(tenant_id)},
        retrieved_chunks=[],
        retrieved_chunk_ids=[uuid.uuid4()],
        retrieved_doc_ids=[doc_id],
        denied_chunk_ids=[uuid.uuid4()] if denied else [],
        prev_hash="0" * 64,
        record_hash="b" * 64,
    )
    return rec


@pytest.mark.asyncio
async def test_audit_endpoints_require_admin(
    async_client: AsyncClient,
    valid_token: str,
) -> None:
    # valid_token has 'analyst', not 'admin'
    headers = {"Authorization": f"Bearer {valid_token}"}
    response = await async_client.get("/v1/audit/verify-chain", headers=headers)
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_audit_verify_chain_endpoint(
    async_client: AsyncClient,
    admin_token: str,
) -> None:
    headers = {"Authorization": f"Bearer {admin_token}"}
    mock_result = ChainVerificationResult(
        is_valid=True,
        total_records_checked=42,
    )

    with (
        patch(
            "app.api.v1.audit.verify_database_chain",
            new_callable=AsyncMock,
            return_value=mock_result,
        ),
        patch("app.api.deps.set_rls_context", new_callable=AsyncMock),
    ):
        response = await async_client.get("/v1/audit/verify-chain", headers=headers)

    assert response.status_code == 200
    data = response.json()
    assert data["is_valid"] is True
    assert data["total_records_checked"] == 42
    assert data["status"] == "VERIFIED_TAMPER_FREE"


@pytest.mark.asyncio
async def test_who_saw_document_endpoint(
    async_client: AsyncClient,
    admin_token: str,
    test_tenant_id: uuid.UUID,
    test_user_id: uuid.UUID,
) -> None:
    doc_id = uuid.uuid4()
    headers = {"Authorization": f"Bearer {admin_token}"}
    mock_records = [make_mock_record(test_tenant_id, test_user_id, doc_id)]

    with (
        patch(
            "app.api.v1.audit.query_who_saw_document",
            new_callable=AsyncMock,
            return_value=mock_records,
        ),
        patch("app.api.deps.set_rls_context", new_callable=AsyncMock),
    ):
        response = await async_client.get(f"/v1/audit/doc/{doc_id}/accessors", headers=headers)

    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    assert data[0]["request_id"] == "req-test-1"
    assert data[0]["retrieved_doc_ids"] == [str(doc_id)]


@pytest.mark.asyncio
async def test_probing_alerts_endpoint(
    async_client: AsyncClient,
    admin_token: str,
    test_tenant_id: uuid.UUID,
    test_user_id: uuid.UUID,
) -> None:
    headers = {"Authorization": f"Bearer {admin_token}"}
    mock_records = [make_mock_record(test_tenant_id, test_user_id, uuid.uuid4(), denied=True)]

    with (
        patch(
            "app.api.v1.audit.detect_probing_attempts",
            new_callable=AsyncMock,
            return_value=mock_records,
        ),
        patch("app.api.deps.set_rls_context", new_callable=AsyncMock),
    ):
        response = await async_client.get("/v1/audit/probing-alerts", headers=headers)

    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    assert len(data[0]["denied_chunk_ids"]) == 1
