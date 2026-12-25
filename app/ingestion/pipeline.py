"""
Ingestion pipeline: load → chunk → embed → store.

Security invariants enforced here:
1. tenant_id is taken from the verified IdentityContext (JWT), NEVER from
   the request body. No caller can inject a different tenant's ID.
2. ACL is specified in the request (what roles/groups/users may access this
   document), but the tenant boundary is always enforced by the JWT identity.
3. Each Chunk row receives a COPY of the full ACL arrays — not a pointer to
   the Document. This means the RLS filter on chunks is a pure single-table
   predicate with no join, preventing any join-bypass attack.
4. On ACL change (future): acl_version is bumped on the Document, and all
   child Chunk rows must be updated atomically in the same transaction.
"""

import uuid
from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.identity import IdentityContext
from app.db.models.chunk import Chunk
from app.db.models.document import Document
from app.ingestion.chunker import ChunkerInterface, FixedSizeChunker
from app.ingestion.embedder import EmbedderInterface, get_embedder
from app.ingestion.loader import load_text


@dataclass
class DocumentACL:
    """ACL specification for a document. Supplied by the admin at ingest time."""

    allowed_roles: list[str]
    allowed_groups: list[str]
    allowed_users: list[uuid.UUID]
    denied_users: list[uuid.UUID]


@dataclass
class IngestResult:
    """Summary returned to the caller after a successful ingest."""

    doc_id: uuid.UUID
    tenant_id: uuid.UUID
    chunk_count: int
    acl_version: int


async def ingest_document(
    *,
    session: AsyncSession,
    identity: IdentityContext,
    title: str,
    source: str,
    classification: str,
    content: str,
    acl: DocumentACL,
    chunker: ChunkerInterface | None = None,
    embedder: EmbedderInterface | None = None,
) -> IngestResult:
    """
    Full ingestion pipeline: text → chunks → embeddings → DB rows.

    Args:
        session:        Active async SQLAlchemy session (must be in a transaction
                        with RLS context already set via set_rls_context).
        identity:       Verified identity — tenant_id is taken from here, always.
        title:          Human-readable document title.
        source:         Origin path/URL (for citation and audit).
        classification: One of: public | internal | confidential | restricted.
        content:        Raw document text.
        acl:            ACL specification for this document.
        chunker:        Chunker to use (defaults to FixedSizeChunker from settings).
        embedder:       Embedder to use (defaults to provider from settings).
    """
    from app.config import settings

    if chunker is None:
        chunker = FixedSizeChunker(
            chunk_size=settings.CHUNK_SIZE,
            chunk_overlap=settings.CHUNK_OVERLAP,
        )
    if embedder is None:
        embedder = get_embedder()

    # --- 1. Load & clean text ---
    text = load_text(content)
    if not text:
        raise ValueError("Document content is empty after cleaning.")

    # --- 2. Create the Document row ---
    acl_dict = {
        "allowed_roles": acl.allowed_roles,
        "allowed_groups": acl.allowed_groups,
        "allowed_users": [str(u) for u in acl.allowed_users],
        "denied_users": [str(u) for u in acl.denied_users],
    }

    document = Document(
        tenant_id=identity.tenant_id,  # ← always from JWT, never from client
        title=title,
        source=source,
        classification=classification,
        acl=acl_dict,
        acl_version=1,
    )
    session.add(document)
    # Flush to get the document.id (needed as FK for chunks)
    await session.flush()

    # --- 3. Chunk the text ---
    text_chunks = chunker.split(text)
    if not text_chunks:
        raise ValueError("Document produced zero chunks after splitting.")

    # --- 4. Embed all chunks in one batch call ---
    chunk_texts = [c.text for c in text_chunks]
    embeddings = await embedder.embed_batch(chunk_texts)

    # --- 5. Create Chunk rows with denormalized ACL ---
    # SECURITY: ACL arrays are copied from the DocumentACL dataclass (which the
    # admin supplied at ingest time), with the tenant_id always from identity.
    chunk_rows = []
    for text_chunk, embedding in zip(text_chunks, embeddings, strict=True):
        chunk = Chunk(
            doc_id=document.id,
            tenant_id=identity.tenant_id,  # ← always from JWT
            chunk_index=text_chunk.index,
            text=text_chunk.text,
            embedding=embedding,
            source=source,
            classification=classification,
            allowed_roles=acl.allowed_roles,
            allowed_groups=acl.allowed_groups,
            allowed_users=acl.allowed_users,
            denied_users=acl.denied_users,
            acl_version=1,
        )
        chunk_rows.append(chunk)

    session.add_all(chunk_rows)
    await session.flush()

    return IngestResult(
        doc_id=document.id,
        tenant_id=identity.tenant_id,
        chunk_count=len(chunk_rows),
        acl_version=1,
    )
