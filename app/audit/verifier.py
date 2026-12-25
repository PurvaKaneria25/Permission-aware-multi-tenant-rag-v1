"""
Audit log verifier and forensic analysis utilities.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from sqlalchemy import any_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.hasher import GENESIS_PREV_HASH, compute_record_hash
from app.db.models.audit import AuditRecord


@dataclass(frozen=True)
class ChainVerificationResult:
    is_valid: bool
    total_records_checked: int
    broken_sequence_number: int | None = None
    error_reason: str | None = None


def verify_chain_in_memory(records: Sequence[AuditRecord]) -> ChainVerificationResult:
    """
    Validates cryptographic hash chain integrity for an ordered sequence of records:
    1. Sequence numbers are strictly contiguous (1, 2, 3...)
    2. prev_hash matches the prior record's record_hash (or GENESIS for #1)
    3. Recomputed record_hash matches the stored record_hash exactly
    """
    if not records:
        return ChainVerificationResult(is_valid=True, total_records_checked=0)

    expected_prev_hash = GENESIS_PREV_HASH

    for idx, record in enumerate(records):
        expected_seq = idx + 1
        if record.sequence_number != expected_seq:
            return ChainVerificationResult(
                is_valid=False,
                total_records_checked=idx,
                broken_sequence_number=record.sequence_number,
                error_reason=f"Sequence discontinuity: expected {expected_seq}, found {record.sequence_number}",
            )

        if record.prev_hash != expected_prev_hash:
            return ChainVerificationResult(
                is_valid=False,
                total_records_checked=idx,
                broken_sequence_number=record.sequence_number,
                error_reason=f"Broken prev_hash link at sequence {record.sequence_number}",
            )

        # Recompute hash
        recomputed = compute_record_hash(
            sequence_number=record.sequence_number,
            timestamp=record.timestamp,
            request_id=record.request_id,
            tenant_id=record.tenant_id,
            user_id=record.user_id,
            roles_snapshot=record.roles_snapshot,
            groups_snapshot=record.groups_snapshot,
            query_hash=record.query_hash,
            filter_applied=record.filter_applied,
            retrieved_chunks=record.retrieved_chunks,
            retrieved_chunk_ids=record.retrieved_chunk_ids,
            retrieved_doc_ids=record.retrieved_doc_ids,
            denied_chunk_ids=record.denied_chunk_ids,
            model_used=record.model_used,
            response_hash=record.response_hash,
            prev_hash=record.prev_hash,
        )

        if recomputed != record.record_hash:
            return ChainVerificationResult(
                is_valid=False,
                total_records_checked=idx,
                broken_sequence_number=record.sequence_number,
                error_reason=f"Tampered record content at sequence {record.sequence_number}: hash mismatch",
            )

        expected_prev_hash = record.record_hash

    return ChainVerificationResult(
        is_valid=True,
        total_records_checked=len(records),
    )


async def verify_database_chain(
    session: AsyncSession,
) -> ChainVerificationResult:
    """Verifies all audit records in the database in sequence order."""
    stmt = select(AuditRecord).order_by(AuditRecord.sequence_number.asc())
    result = await session.execute(stmt)
    records = result.scalars().all()
    return verify_chain_in_memory(records)


async def query_who_saw_document(
    session: AsyncSession,
    tenant_id: UUID,
    doc_id: UUID,
) -> list[AuditRecord]:
    """Answers: 'Who saw document X?' within a tenant."""
    stmt = (
        select(AuditRecord)
        .where(
            AuditRecord.tenant_id == tenant_id,
            doc_id == any_(AuditRecord.retrieved_doc_ids),
        )
        .order_by(AuditRecord.timestamp.desc())
    )
    result = await session.execute(stmt)
    return list(result.scalars().all())


async def query_user_access_history(
    session: AsyncSession,
    tenant_id: UUID,
    user_id: UUID,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
) -> list[AuditRecord]:
    """Answers: 'What did user Y access within this timeframe?'"""
    stmt = select(AuditRecord).where(
        AuditRecord.tenant_id == tenant_id,
        AuditRecord.user_id == user_id,
    )
    if start_time:
        stmt = stmt.where(AuditRecord.timestamp >= start_time)
    if end_time:
        stmt = stmt.where(AuditRecord.timestamp <= end_time)

    stmt = stmt.order_by(AuditRecord.timestamp.desc())
    result = await session.execute(stmt)
    return list(result.scalars().all())


async def detect_probing_attempts(
    session: AsyncSession,
    tenant_id: UUID,
    min_denied_chunks: int = 1,
) -> list[AuditRecord]:
    """
    Identifies queries that matched denied chunks — surfacing attempts to probe
    or paraphrase restricted documents.
    """
    stmt = (
        select(AuditRecord)
        .where(
            AuditRecord.tenant_id == tenant_id,
            func.cardinality(AuditRecord.denied_chunk_ids) >= min_denied_chunks,
        )
        .order_by(AuditRecord.timestamp.desc())
    )
    result = await session.execute(stmt)
    return list(result.scalars().all())
