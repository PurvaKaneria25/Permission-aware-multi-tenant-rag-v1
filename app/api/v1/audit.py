"""
Audit log querying and forensic verification endpoints.
Access is restricted strictly to the 'admin' role.
"""

from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_rls_db_session, require_role
from app.audit.verifier import (
    ChainVerificationResult,
    detect_probing_attempts,
    query_user_access_history,
    query_who_saw_document,
    verify_database_chain,
)
from app.auth.identity import IdentityContext

router = APIRouter(prefix="/v1/audit", tags=["Audit & Forensics"])


class VerificationResponse(BaseModel):
    is_valid: bool
    total_records_checked: int
    broken_sequence_number: int | None = None
    error_reason: str | None = None
    status: str


class AuditLogEntryResponse(BaseModel):
    sequence_number: int
    timestamp: datetime
    request_id: str
    tenant_id: UUID
    user_id: UUID
    roles_snapshot: list[str]
    groups_snapshot: list[str]
    query_hash: str
    query_text: str | None
    retrieved_chunk_ids: list[UUID]
    retrieved_doc_ids: list[UUID]
    denied_chunk_ids: list[UUID]
    prev_hash: str
    record_hash: str


@router.get(
    "/verify-chain",
    response_model=VerificationResponse,
    summary="Verify cryptographic audit log hash chain integrity",
)
async def verify_chain_endpoint(
    identity: IdentityContext = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_rls_db_session),
) -> VerificationResponse:
    """
    Verifies that the audit log hash chain has not been tampered with.
    Detects any inserted, modified, or deleted records.
    """
    result: ChainVerificationResult = await verify_database_chain(session)
    return VerificationResponse(
        is_valid=result.is_valid,
        total_records_checked=result.total_records_checked,
        broken_sequence_number=result.broken_sequence_number,
        error_reason=result.error_reason,
        status="VERIFIED_TAMPER_FREE" if result.is_valid else "TAMPERING_DETECTED",
    )


@router.get(
    "/doc/{doc_id}/accessors",
    response_model=list[AuditLogEntryResponse],
    summary="Who accessed document X?",
)
async def who_saw_document_endpoint(
    doc_id: UUID,
    identity: IdentityContext = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_rls_db_session),
) -> list[AuditLogEntryResponse]:
    """Answers forensic inquiry: 'Who saw document X?' within this tenant."""
    records = await query_who_saw_document(session, identity.tenant_id, doc_id)
    return [
        AuditLogEntryResponse(
            sequence_number=r.sequence_number,
            timestamp=r.timestamp,
            request_id=r.request_id,
            tenant_id=r.tenant_id,
            user_id=r.user_id,
            roles_snapshot=r.roles_snapshot,
            groups_snapshot=r.groups_snapshot,
            query_hash=r.query_hash,
            query_text=r.query_text,
            retrieved_chunk_ids=r.retrieved_chunk_ids,
            retrieved_doc_ids=r.retrieved_doc_ids,
            denied_chunk_ids=r.denied_chunk_ids,
            prev_hash=r.prev_hash,
            record_hash=r.record_hash,
        )
        for r in records
    ]


@router.get(
    "/user/{user_id}/history",
    response_model=list[AuditLogEntryResponse],
    summary="What did user Y access?",
)
async def user_access_history_endpoint(
    user_id: UUID,
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    identity: IdentityContext = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_rls_db_session),
) -> list[AuditLogEntryResponse]:
    """Answers forensic inquiry: 'What did user Y access within this timeframe?'"""
    records = await query_user_access_history(
        session, identity.tenant_id, user_id, start_time, end_time
    )
    return [
        AuditLogEntryResponse(
            sequence_number=r.sequence_number,
            timestamp=r.timestamp,
            request_id=r.request_id,
            tenant_id=r.tenant_id,
            user_id=r.user_id,
            roles_snapshot=r.roles_snapshot,
            groups_snapshot=r.groups_snapshot,
            query_hash=r.query_hash,
            query_text=r.query_text,
            retrieved_chunk_ids=r.retrieved_chunk_ids,
            retrieved_doc_ids=r.retrieved_doc_ids,
            denied_chunk_ids=r.denied_chunk_ids,
            prev_hash=r.prev_hash,
            record_hash=r.record_hash,
        )
        for r in records
    ]


@router.get(
    "/probing-alerts",
    response_model=list[AuditLogEntryResponse],
    summary="Detect permission probing attempts",
)
async def probing_alerts_endpoint(
    min_denied_chunks: int = Query(default=1, ge=1),
    identity: IdentityContext = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_rls_db_session),
) -> list[AuditLogEntryResponse]:
    """Surfaces queries that matched restricted chunks (probing attempts)."""
    records = await detect_probing_attempts(
        session, identity.tenant_id, min_denied_chunks=min_denied_chunks
    )
    return [
        AuditLogEntryResponse(
            sequence_number=r.sequence_number,
            timestamp=r.timestamp,
            request_id=r.request_id,
            tenant_id=r.tenant_id,
            user_id=r.user_id,
            roles_snapshot=r.roles_snapshot,
            groups_snapshot=r.groups_snapshot,
            query_hash=r.query_hash,
            query_text=r.query_text,
            retrieved_chunk_ids=r.retrieved_chunk_ids,
            retrieved_doc_ids=r.retrieved_doc_ids,
            denied_chunk_ids=r.denied_chunk_ids,
            prev_hash=r.prev_hash,
            record_hash=r.record_hash,
        )
        for r in records
    ]
