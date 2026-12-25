"""
RAG orchestration service: retrieval → prompt synthesis → LLM generation → audit log.
"""

import uuid
from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.logger import log_retrieval
from app.auth.identity import IdentityContext
from app.llm.factory import get_llm_provider
from app.llm.interface import LLMInterface
from app.llm.prompt_builder import UNIFORM_NO_DATA_RESPONSE, Citation, build_rag_prompt
from app.retrieval.filter_builder import describe_filter
from app.retrieval.vector_search import search_chunks_with_probing


@dataclass(frozen=True)
class RAGQueryResult:
    request_id: str
    query: str
    answer: str
    citations: list[Citation]
    model: str


async def execute_rag_query(
    *,
    session: AsyncSession,
    identity: IdentityContext,
    query_text: str,
    top_k: int = 5,
    score_threshold: float = 0.0,
    temperature: float = 0.0,
    use_cache: bool = True,
    llm: LLMInterface | None = None,
    request_id: str | None = None,
) -> RAGQueryResult:
    """
    Executes a complete, permission-aware RAG query lifecycle:
    1. Pre-filtered vector retrieval (enforcing PostgreSQL RLS)
    2. Probing attempt detection (recording denied chunk IDs)
    3. Injection-contained prompt construction with citation mapping
    4. Model answer generation (or uniform rejection if zero authorized chunks)
    5. Immutable cryptographic audit logging with response hash
    """
    clean_query = query_text.strip()
    req_id = request_id or str(uuid.uuid4())
    provider = llm or get_llm_provider()

    # Fail closed if query is empty
    if not clean_query:
        return RAGQueryResult(
            request_id=req_id,
            query=clean_query,
            answer=UNIFORM_NO_DATA_RESPONSE,
            citations=[],
            model=provider.model_name,
        )

    # 1. Permission-aware retrieval with probing detection
    authorized_chunks, denied_chunk_ids = await search_chunks_with_probing(
        session=session,
        identity=identity,
        query_text=clean_query,
        top_k=top_k,
        score_threshold=score_threshold,
        use_cache=use_cache,
    )

    # 2. Zero-result uniform privacy: don't reveal existence
    if not authorized_chunks:
        answer = UNIFORM_NO_DATA_RESPONSE
        await log_retrieval(
            session=session,
            identity=identity,
            request_id=req_id,
            query_text=clean_query,
            filter_applied=describe_filter(identity),
            retrieved_candidates=[],
            denied_chunk_ids=denied_chunk_ids,
            model_used=provider.model_name,
            response_text=answer,
        )
        return RAGQueryResult(
            request_id=req_id,
            query=clean_query,
            answer=answer,
            citations=[],
            model=provider.model_name,
        )

    # 3. Construct prompt with untrusted data containment
    system_prompt, user_prompt, citations = build_rag_prompt(
        query=clean_query,
        chunks=authorized_chunks,
    )

    # 4. Generate response
    llm_resp = await provider.generate(
        prompt=user_prompt,
        system_prompt=system_prompt,
        temperature=temperature,
    )
    answer = llm_resp.content

    # 5. Append-only cryptographic audit logging
    await log_retrieval(
        session=session,
        identity=identity,
        request_id=req_id,
        query_text=clean_query,
        filter_applied=describe_filter(identity),
        retrieved_candidates=authorized_chunks,
        denied_chunk_ids=denied_chunk_ids,
        model_used=provider.model_name,
        response_text=answer,
    )

    return RAGQueryResult(
        request_id=req_id,
        query=clean_query,
        answer=answer,
        citations=citations,
        model=provider.model_name,
    )
