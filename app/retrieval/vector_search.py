"""
Permission-aware vector search engine using pgvector.

SECURITY ARCHITECTURE:
- Pre-filtering: Authorization filters are placed directly in the SQL WHERE clause
  alongside pgvector's distance operator (`<=>`).
- LIMIT k runs AFTER authorization, never before.
- Even if the WHERE clause is omitted due to a developer bug, PostgreSQL's
  FORCE ROW LEVEL SECURITY policy intercepts the scan and strips unauthorized rows.
"""

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import not_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.identity import IdentityContext
from app.db.models.chunk import Chunk
from app.ingestion.embedder import EmbedderInterface, get_embedder
from app.retrieval.cache import retrieval_cache
from app.retrieval.filter_builder import build_retrieval_filter


@dataclass(frozen=True)
class RetrievedChunk:
    """
    Authorized chunk candidate returned by vector search.
    Internal ACL arrays are deliberately omitted to prevent unauthorized metadata leakage.
    """

    chunk_id: UUID
    doc_id: UUID
    tenant_id: UUID
    text: str
    similarity_score: float
    classification: str
    source: str


async def search_chunks(
    *,
    session: AsyncSession,
    identity: IdentityContext,
    query_text: str,
    top_k: int = 5,
    score_threshold: float = 0.0,
    use_cache: bool = True,
    embedder: EmbedderInterface | None = None,
) -> list[RetrievedChunk]:
    """
    Executes a permission-filtered vector similarity search over chunks.

    1. Checks permission-scoped cache.
    2. Embeds the query vector using the configured embedder.
    3. Builds the server-side authorization filter from the JWT identity.
    4. Evaluates cosine similarity with LIMIT applied after the filter.
    5. Caches and returns authorized candidate chunks.
    """
    clean_query = query_text.strip()
    if not clean_query:
        return []

    # Fail closed on missing identity attributes
    if not identity.tenant_id or not identity.user_id:
        return []

    # 1. Check scoped cache
    if use_cache:
        cached = retrieval_cache.get(identity, clean_query)
        if cached is not None:
            return cached

    # 2. Embed the query
    if embedder is None:
        embedder = get_embedder()

    query_vector = await embedder.embed(clean_query)

    # 3. Build SQL query with pre-filter + pgvector cosine distance
    distance_expr = Chunk.embedding.cosine_distance(query_vector)
    similarity_expr = (1.0 - distance_expr).label("similarity_score")

    stmt = (
        select(Chunk, similarity_expr)
        .where(build_retrieval_filter(identity))
        .order_by(distance_expr.asc())
        .limit(max(1, top_k))
    )

    result = await session.execute(stmt)
    rows = result.all()

    # 4. Map to clean candidate list
    retrieved_chunks: list[RetrievedChunk] = []
    for chunk, score in rows:
        sim_score = float(score) if score is not None else 0.0
        if sim_score < score_threshold:
            continue

        retrieved_chunks.append(
            RetrievedChunk(
                chunk_id=chunk.id,
                doc_id=chunk.doc_id,
                tenant_id=chunk.tenant_id,
                text=chunk.text,
                similarity_score=sim_score,
                classification=chunk.classification,
                source=chunk.source,
            )
        )

    # 5. Populate scoped cache
    if use_cache:
        retrieval_cache.set(identity, clean_query, retrieved_chunks)

    return retrieved_chunks


async def search_chunks_with_probing(
    *,
    session: AsyncSession,
    identity: IdentityContext,
    query_text: str,
    top_k: int = 5,
    score_threshold: float = 0.0,
    use_cache: bool = True,
    embedder: EmbedderInterface | None = None,
) -> tuple[list[RetrievedChunk], list[UUID]]:
    """
    Executes permission-filtered retrieval and additionally surfaces
    'considered-but-denied' chunk IDs within the tenant to detect probing attempts.
    """
    authorized_chunks = await search_chunks(
        session=session,
        identity=identity,
        query_text=query_text,
        top_k=top_k,
        score_threshold=score_threshold,
        use_cache=use_cache,
        embedder=embedder,
    )

    clean_query = query_text.strip()
    if not clean_query or not identity.tenant_id:
        return authorized_chunks, []

    if embedder is None:
        embedder = get_embedder()

    query_vector = await embedder.embed(clean_query)
    distance_expr = Chunk.embedding.cosine_distance(query_vector)

    # Find chunks in the SAME tenant that are semantically similar but blocked by ACL
    denied_stmt = (
        select(Chunk.id)
        .where(
            Chunk.tenant_id == identity.tenant_id,
            not_(build_retrieval_filter(identity)),
        )
        .order_by(distance_expr.asc())
        .limit(top_k)
    )

    result = await session.execute(denied_stmt)
    denied_ids = [row[0] for row in result.all()]

    return authorized_chunks, denied_ids
