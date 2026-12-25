import uuid
from datetime import UTC, datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def utc_now() -> datetime:
    return datetime.now(UTC)


class Document(Base):
    """
    Parent document — the source of truth for ACL.

    Security note: tenant_id is set from the verified JWT at ingestion time,
    never from the request body. The ACL dict is copied into every child chunk
    at ingestion so filtering runs entirely inside the DB without joins.
    """

    __tablename__ = "documents"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    source: Mapped[str] = mapped_column(String(1024), nullable=False)
    classification: Mapped[str] = mapped_column(String(50), nullable=False, default="internal")

    # ACL stored as JSONB for human-readable audit; actual enforcement uses
    # denormalized arrays on each chunk row.
    acl: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)

    # Monotonic counter. Bump when ACL changes; chunk rows inherit the new version
    # so stale-chunk detection is O(1).
    acl_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    chunks: Mapped[list["Chunk"]] = relationship(  # noqa: F821
        "Chunk", back_populates="document", cascade="all, delete-orphan"
    )
