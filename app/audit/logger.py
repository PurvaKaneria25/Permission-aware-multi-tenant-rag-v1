"""
Audit logger: appends tamper-evident audit records to PostgreSQL with SHA-256 hash chaining.
"""

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.hasher import GENESIS_PREV_HASH, compute_record_hash, hash_string
from app.auth.identity import IdentityContext
from app.db.models.audit import AuditRecord
from app.retrieval.vector_search import RetrievedChunk


def utc_now() -> datetime:
    return datetime.now(UTC)


async def log_retrieval(
    *,
    session: AsyncSession,
    identity: IdentityContext,
    request_id: str,
    query_text: str,
    filter_applied: dict,
    retrieved_candidates: list[RetrievedChunk],
    denied_chunk_ids: list[UUID] | None = None,
    model_used: str | None = None,
    response_text: str | None = None,
    timestamp: datetime | None = None,
) -> AuditRecord:
    """
    Appends an immutable, hash-chained record of a retrieval request.

    Acquires an exclusive lock on the tail of the audit chain to ensure
    monotonically ordered sequence numbers and gapless hash links even under
    concurrent requests.
    """
    record_timestamp = timestamp or utc_now()
    clean_query = query_text.strip()
    q_hash = hash_string(clean_query)
    resp_hash = hash_string(response_text) if response_text else None
    denied_ids = denied_chunk_ids or []

    # Map retrieved chunks
    retrieved_data = [
        {
            "chunk_id": str(c.chunk_id),
            "doc_id": str(c.doc_id),
            "score": round(c.similarity_score, 4),
            "classification": c.classification,
            "source": c.source,
        }
        for c in retrieved_candidates
    ]
    retrieved_chunk_ids = [c.chunk_id for c in retrieved_candidates]
    retrieved_doc_ids = sorted(list(set(c.doc_id for c in retrieved_candidates)))

    # Fetch tail of the chain with row lock to serialize chain links
    stmt = (
        select(AuditRecord.sequence_number, AuditRecord.record_hash)
        .order_by(AuditRecord.sequence_number.desc())
        .limit(1)
        .with_for_update()
    )
    result = await session.execute(stmt)
    last_entry = result.first()

    if last_entry:
        sequence_number = last_entry[0] + 1
        prev_hash = last_entry[1]
    else:
        sequence_number = 1
        prev_hash = GENESIS_PREV_HASH

    record_hash = compute_record_hash(
        sequence_number=sequence_number,
        timestamp=record_timestamp,
        request_id=request_id,
        tenant_id=identity.tenant_id,
        user_id=identity.user_id,
        roles_snapshot=list(identity.roles),
        groups_snapshot=list(identity.groups),
        query_hash=q_hash,
        filter_applied=filter_applied,
        retrieved_chunks=retrieved_data,
        retrieved_chunk_ids=retrieved_chunk_ids,
        retrieved_doc_ids=retrieved_doc_ids,
        denied_chunk_ids=denied_ids,
        model_used=model_used,
        response_hash=resp_hash,
        prev_hash=prev_hash,
    )

    record = AuditRecord(
        sequence_number=sequence_number,
        timestamp=record_timestamp,
        request_id=request_id,
        tenant_id=identity.tenant_id,
        user_id=identity.user_id,
        roles_snapshot=sorted(list(identity.roles)),
        groups_snapshot=sorted(list(identity.groups)),
        query_text=clean_query,
        query_hash=q_hash,
        filter_applied=filter_applied,
        retrieved_chunks=retrieved_data,
        retrieved_chunk_ids=retrieved_chunk_ids,
        retrieved_doc_ids=retrieved_doc_ids,
        denied_chunk_ids=denied_ids,
        model_used=model_used,
        response_hash=resp_hash,
        prev_hash=prev_hash,
        record_hash=record_hash,
    )

    session.add(record)
    await session.flush()
    return record
