"""
Integration-style tests for the ingestion pipeline.

These tests use the MockEmbedder and a mocked DB session to verify the full
pipeline (load → chunk → embed → persist) without requiring a running Postgres.

DB integration tests (with real RLS) are in tests/integration/.
"""

import uuid
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.auth.identity import IdentityContext
from app.ingestion.chunker import FixedSizeChunker
from app.ingestion.embedder import MockEmbedder
from app.ingestion.pipeline import DocumentACL, ingest_document


def make_identity(
    tenant_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
    roles: set[str] | None = None,
) -> IdentityContext:
    return IdentityContext(
        tenant_id=tenant_id or uuid.uuid4(),
        user_id=user_id or uuid.uuid4(),
        roles=frozenset(roles or {"admin"}),
        groups=frozenset(),
    )


@pytest.fixture
def mock_session() -> MagicMock:
    """Minimal async SQLAlchemy session mock."""
    session = MagicMock()
    session.add = MagicMock()
    session.add_all = MagicMock()
    session.flush = AsyncMock()
    session.begin = MagicMock()
    session.begin.return_value.__aenter__ = AsyncMock(return_value=None)
    session.begin.return_value.__aexit__ = AsyncMock(return_value=False)
    return session


@pytest.mark.asyncio
async def test_ingest_creates_correct_chunk_count(mock_session: MagicMock) -> None:
    identity = make_identity()
    chunker = FixedSizeChunker(chunk_size=50, chunk_overlap=5)
    embedder = MockEmbedder(dim=8)

    # 200-character document → expect ~5 chunks with size=50, overlap=5
    content = "A" * 200

    result = await ingest_document(
        session=mock_session,
        identity=identity,
        title="Test Document",
        source="test/source.txt",
        classification="internal",
        content=content,
        acl=DocumentACL(
            allowed_roles=["admin"], allowed_groups=[], allowed_users=[], denied_users=[]
        ),
        chunker=chunker,
        embedder=embedder,
    )

    assert result.chunk_count > 0
    # Verify session.add_all was called (chunk rows persisted)
    mock_session.add_all.assert_called_once()
    chunks_arg = mock_session.add_all.call_args[0][0]
    assert len(chunks_arg) == result.chunk_count


@pytest.mark.asyncio
async def test_tenant_id_always_from_identity(mock_session: MagicMock) -> None:
    """
    Critical security test: even if someone patches the payload, the tenant_id
    on every persisted row must equal identity.tenant_id.
    """
    trusted_tenant = uuid.uuid4()
    identity = make_identity(tenant_id=trusted_tenant)
    chunker = FixedSizeChunker(chunk_size=100, chunk_overlap=10)
    embedder = MockEmbedder(dim=8)

    result = await ingest_document(
        session=mock_session,
        identity=identity,
        title="Sensitive Document",
        source="hr/salaries.txt",
        classification="confidential",
        content="Salary: $150,000. Performance: Excellent.",
        acl=DocumentACL(allowed_roles=["hr"], allowed_groups=[], allowed_users=[], denied_users=[]),
        chunker=chunker,
        embedder=embedder,
    )

    # Verify result tenant matches identity
    assert result.tenant_id == trusted_tenant

    # Verify the Document row was created with the correct tenant_id
    doc_row = mock_session.add.call_args[0][0]
    assert doc_row.tenant_id == trusted_tenant

    # Verify all chunk rows have the correct tenant_id
    chunks = mock_session.add_all.call_args[0][0]
    for chunk in chunks:
        assert chunk.tenant_id == trusted_tenant, (
            f"Chunk tenant_id {chunk.tenant_id} != identity tenant_id {trusted_tenant}"
        )


@pytest.mark.asyncio
async def test_acl_copied_to_all_chunks(mock_session: MagicMock) -> None:
    """Every chunk must carry an exact copy of the document's ACL arrays."""
    identity = make_identity()
    allowed_user = uuid.uuid4()
    denied_user = uuid.uuid4()
    acl = DocumentACL(
        allowed_roles=["admin", "analyst"],
        allowed_groups=["finance"],
        allowed_users=[allowed_user],
        denied_users=[denied_user],
    )
    chunker = FixedSizeChunker(chunk_size=60, chunk_overlap=5)
    embedder = MockEmbedder(dim=8)

    await ingest_document(
        session=mock_session,
        identity=identity,
        title="ACL Test Doc",
        source="test/acl.txt",
        classification="confidential",
        content="X" * 180,
        acl=acl,
        chunker=chunker,
        embedder=embedder,
    )

    chunks = mock_session.add_all.call_args[0][0]
    for chunk in chunks:
        assert set(chunk.allowed_roles) == {"admin", "analyst"}
        assert set(chunk.allowed_groups) == {"finance"}
        assert allowed_user in chunk.allowed_users
        assert denied_user in chunk.denied_users


@pytest.mark.asyncio
async def test_empty_content_raises(mock_session: MagicMock) -> None:
    identity = make_identity()
    with pytest.raises(ValueError, match="empty"):
        await ingest_document(
            session=mock_session,
            identity=identity,
            title="Empty",
            source="empty.txt",
            classification="public",
            content="   ",
            acl=DocumentACL([], [], [], []),
        )


@pytest.mark.asyncio
async def test_embedding_count_matches_chunk_count(mock_session: MagicMock) -> None:
    """Each chunk must have exactly one embedding vector."""
    identity = make_identity()
    dim = 16
    chunker = FixedSizeChunker(chunk_size=40, chunk_overlap=4)
    embedder = MockEmbedder(dim=dim)

    await ingest_document(
        session=mock_session,
        identity=identity,
        title="Embedding Count Test",
        source="test/embed.txt",
        classification="internal",
        content="B" * 160,
        acl=DocumentACL(
            allowed_roles=["viewer"], allowed_groups=[], allowed_users=[], denied_users=[]
        ),
        chunker=chunker,
        embedder=embedder,
    )

    chunks = mock_session.add_all.call_args[0][0]
    for chunk in chunks:
        assert len(chunk.embedding) == dim
