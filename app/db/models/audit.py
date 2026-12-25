import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import BigInteger, DateTime, ForeignKey, Index, String, Text
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def utc_now() -> datetime:
    return datetime.now(UTC)


class AuditRecord(Base):
    """
    Append-only, cryptographically hash-chained audit record.

    SECURITY DESIGN:
    1. Immutable: Database triggers and grants forbid UPDATE and DELETE operations.
    2. Tamper-evident: Each row includes `prev_hash` pointing to the previous entry,
       and `record_hash = SHA256(canonical_fields + prev_hash)`.
    3. Monotonic sequencing: `sequence_number` guarantees deterministic chain verification.
    4. Probing detection: Records `denied_chunk_ids` to flag users attempting to retrieve
       restricted or confidential documents.
    """

    __tablename__ = "audit_log"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    sequence_number: Mapped[int] = mapped_column(
        BigInteger, nullable=False, unique=True, index=True
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )
    request_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    # Actor identity
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    roles_snapshot: Mapped[list[str]] = mapped_column(
        ARRAY(String(100)), nullable=False, default=list
    )
    groups_snapshot: Mapped[list[str]] = mapped_column(
        ARRAY(String(100)), nullable=False, default=list
    )

    # Query & filter
    query_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    query_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    filter_applied: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    # Retrieval outcomes
    retrieved_chunks: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list
    )
    retrieved_chunk_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID(as_uuid=True)), nullable=False, default=list
    )
    retrieved_doc_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID(as_uuid=True)), nullable=False, default=list
    )
    denied_chunk_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID(as_uuid=True)), nullable=False, default=list
    )

    # LLM inference metadata (for Step 5)
    model_used: Mapped[str | None] = mapped_column(String(100), nullable=True)
    response_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Cryptographic hash chain
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)

    __table_args__ = (
        Index("ix_audit_tenant_timestamp", "tenant_id", "timestamp"),
        Index("ix_audit_tenant_user", "tenant_id", "user_id"),
    )
