"""
Retrieval candidate query endpoint: POST /v1/retrieval/search.

Security principles:
- Client never provides permissions or tenant IDs.
- Identity is derived strictly server-side from verified Bearer token.
- DB session is initialized with SET LOCAL RLS session variables.
- Internal ACL structures and unauthorized metadata are not returned.
"""

import uuid
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_identity, get_rls_db_session
from app.audit.logger import log_retrieval
from app.auth.identity import IdentityContext
from app.llm.rag_service import execute_rag_query
from app.retrieval.filter_builder import describe_filter
from app.retrieval.vector_search import search_chunks_with_probing

router = APIRouter(prefix="/v1", tags=["Retrieval"])


class CitationResponse(BaseModel):
    citation_index: int
    chunk_id: UUID
    doc_id: UUID
    source: str
    snippet: str
    classification: str


class RAGQueryRequest(BaseModel):
    query: str = Field(
        ...,
        min_length=1,
        max_length=4096,
        description="User question.",
        examples=["What were our operating costs in Q3?"],
    )
    top_k: int = Field(default=5, ge=1, le=50)
    score_threshold: float = Field(default=0.0, ge=0.0, le=1.0)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    use_cache: bool = True


class RAGQueryResponse(BaseModel):
    request_id: str
    query: str
    answer: str
    citations: list[CitationResponse]
    model: str


@router.post(
    "/query",
    response_model=RAGQueryResponse,
    status_code=status.HTTP_200_OK,
    summary="Execute full permission-aware RAG query with LLM generation",
)
async def rag_query_endpoint(
    payload: RAGQueryRequest,
    response: Response,
    identity: IdentityContext = Depends(get_current_identity),
    session: AsyncSession = Depends(get_rls_db_session),
    x_request_id: str | None = Header(default=None),
) -> RAGQueryResponse:
    """
    Full end-to-end RAG answer generation:
    1. Pre-filtered vector retrieval enforcing PostgreSQL RLS
    2. Zero unauthorized chunks reach context window
    3. Untrusted context containment against prompt injection
    4. Tamper-evident hash-chained audit logging
    """
    req_id = x_request_id or str(uuid.uuid4())
    result = await execute_rag_query(
        session=session,
        identity=identity,
        query_text=payload.query,
        top_k=payload.top_k,
        score_threshold=payload.score_threshold,
        temperature=payload.temperature,
        use_cache=payload.use_cache,
        request_id=req_id,
    )
    response.headers["X-Request-ID"] = result.request_id

    citations_resp = [
        CitationResponse(
            citation_index=c.citation_index,
            chunk_id=c.chunk_id,
            doc_id=c.doc_id,
            source=c.source,
            snippet=c.snippet,
            classification=c.classification,
        )
        for c in result.citations
    ]

    return RAGQueryResponse(
        request_id=result.request_id,
        query=result.query,
        answer=result.answer,
        citations=citations_resp,
        model=result.model,
    )


class RetrievalSearchRequest(BaseModel):
    query: str = Field(
        ...,
        min_length=1,
        max_length=4096,
        description="Search query string.",
        examples=["What are the Q3 operating costs?"],
    )
    top_k: int = Field(
        default=5,
        ge=1,
        le=50,
        description="Maximum number of candidate chunks to return.",
    )
    score_threshold: float = Field(
        default=0.0,
        ge=0.0,
        le=1.0,
        description="Minimum cosine similarity score (0.0 to 1.0).",
    )
    use_cache: bool = Field(
        default=True,
        description="Whether to utilize the permission-scoped retrieval cache.",
    )


class ChunkCandidateResponse(BaseModel):
    chunk_id: UUID
    doc_id: UUID
    text: str
    similarity_score: float
    classification: str
    source: str


class RetrievalSearchResponse(BaseModel):
    request_id: str
    query: str
    count: int
    results: list[ChunkCandidateResponse]


@router.post(
    "/retrieval/search",
    response_model=RetrievalSearchResponse,
    status_code=status.HTTP_200_OK,
    summary="Search permission-authorized vector chunks",
)
async def retrieval_search(
    payload: RetrievalSearchRequest,
    response: Response,
    identity: IdentityContext = Depends(get_current_identity),
    session: AsyncSession = Depends(get_rls_db_session),
    x_request_id: str | None = Header(default=None),
) -> RetrievalSearchResponse:
    """
    Retrieves top-k similar document chunks that the authenticated caller is
    explicitly authorized to view, and writes a tamper-evident audit record.
    """
    req_id = x_request_id or str(uuid.uuid4())
    response.headers["X-Request-ID"] = req_id

    candidates, denied_ids = await search_chunks_with_probing(
        session=session,
        identity=identity,
        query_text=payload.query,
        top_k=payload.top_k,
        score_threshold=payload.score_threshold,
        use_cache=payload.use_cache,
    )

    # Append-only audit log
    await log_retrieval(
        session=session,
        identity=identity,
        request_id=req_id,
        query_text=payload.query,
        filter_applied=describe_filter(identity),
        retrieved_candidates=candidates,
        denied_chunk_ids=denied_ids,
    )

    results = [
        ChunkCandidateResponse(
            chunk_id=c.chunk_id,
            doc_id=c.doc_id,
            text=c.text,
            similarity_score=round(c.similarity_score, 4),
            classification=c.classification,
            source=c.source,
        )
        for c in candidates
    ]

    return RetrievalSearchResponse(
        request_id=req_id,
        query=payload.query,
        count=len(results),
        results=results,
    )
