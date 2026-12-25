import uuid
from datetime import UTC, datetime

from pgvector.sqlalchemy import Vector
from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.dialects.postgresql import ARRAY, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.config import settings
from app.db.base import Base


def utc_now() -> datetime:
    return datetime.now(UTC)


class Chunk(Base):
    """
    Individual text chunk derived from a Document.

    Security design — denormalized ACL arrays:
    - allowed_roles, allowed_groups, allowed_users, denied_users are COPIED
      from the parent Document at ingestion time (not joined at query time).
    - This means every retrieval filter is a single-table predicate; no join
      can be bypassed or short-circuited by a crafty query.
    - When a Document's ACL changes, all child chunks must be re-written
      (acl_version bump triggers this process in Step 5+).

    RLS enforced via Postgres policy (see migration 002).
    """

    __tablename__ = "chunks"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    doc_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("documents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # Redundant denormalization: keeps the RLS tenant check a single-column
    # predicate without a subquery join to documents.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False)
    text: Mapped[str] = mapped_column(Text, nullable=False)

    # Vector stored as pgvector type; dimension set from settings at migration time.
    # Cannot be changed without dropping and recreating the column.
    embedding: Mapped[list] = mapped_column(Vector(settings.EMBEDDING_DIM), nullable=False)

    source: Mapped[str] = mapped_column(String(1024), nullable=False)
    classification: Mapped[str] = mapped_column(String(50), nullable=False, default="internal")

    # --- ACL arrays (denormalized copy of parent document's ACL) ---
    # Stored as Postgres text[] / uuid[] for O(1) overlap checks with the && operator.
    allowed_roles: Mapped[list] = mapped_column(
        ARRAY(String(100)), nullable=False, server_default="{}"
    )
    allowed_groups: Mapped[list] = mapped_column(
        ARRAY(String(100)), nullable=False, server_default="{}"
    )
    allowed_users: Mapped[list] = mapped_column(
        ARRAY(UUID(as_uuid=True)), nullable=False, server_default="{}"
    )
    denied_users: Mapped[list] = mapped_column(
        ARRAY(UUID(as_uuid=True)), nullable=False, server_default="{}"
    )

    acl_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    document: Mapped["Document"] = relationship(  # noqa: F821
        "Document", back_populates="chunks"
    )
