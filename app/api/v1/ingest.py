"""Ingestion API endpoint: POST /v1/ingest"""

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_rls_db_session, require_role
from app.auth.identity import IdentityContext
from app.ingestion.pipeline import DocumentACL, IngestResult, ingest_document

router = APIRouter(prefix="/v1", tags=["Ingestion"])


class DocumentACLRequest(BaseModel):
    """
    Client-supplied ACL specification.

    Security note: tenant_id is NEVER a field here. Tenancy is derived from
    the Bearer token only. A malicious client cannot ingest a document into
    another tenant's namespace by manipulating this payload.
    """

    allowed_roles: list[str] = Field(
        default_factory=list,
        description="Roles that may access this document.",
        examples=[["admin", "analyst"]],
    )
    allowed_groups: list[str] = Field(
        default_factory=list,
        description="Groups that may access this document.",
    )
    allowed_users: list[uuid.UUID] = Field(
        default_factory=list,
        description="Explicit user UUIDs that may access this document.",
    )
    denied_users: list[uuid.UUID] = Field(
        default_factory=list,
        description="Explicit user UUIDs permanently denied (overrides any allow).",
    )


class IngestRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=512)
    source: str = Field(
        ...,
        min_length=1,
        max_length=1024,
        description="Origin path or URL used for citation and audit.",
    )
    classification: Literal["public", "internal", "confidential", "restricted"] = "internal"
    content: str = Field(..., min_length=1, description="Raw document text to ingest.")
    acl: DocumentACLRequest = Field(default_factory=DocumentACLRequest)


class IngestResponse(BaseModel):
    doc_id: uuid.UUID
    tenant_id: uuid.UUID
    chunk_count: int
    acl_version: int
    message: str


@router.post(
    "/ingest",
    response_model=IngestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a document with ACL-tagged chunks",
)
async def ingest(
    payload: IngestRequest,
    identity: IdentityContext = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_rls_db_session),
) -> IngestResponse:
    """
    Ingests a document and creates permission-tagged vector chunks.

    **Access control:**  Requires the `admin` role in the JWT.

    **Tenant isolation:**  The `tenant_id` on every created row is taken from
    the verified JWT — the request body has no `tenant_id` field by design.

    **ACL inheritance:**  Every chunk produced from this document receives an
    exact copy of the supplied `acl` arrays, so retrieval filtering requires
    no cross-table joins.
    """
    try:
        async with session.begin():
            result: IngestResult = await ingest_document(
                session=session,
                identity=identity,
                title=payload.title,
                source=payload.source,
                classification=payload.classification,
                content=payload.content,
                acl=DocumentACL(
                    allowed_roles=payload.acl.allowed_roles,
                    allowed_groups=payload.acl.allowed_groups,
                    allowed_users=payload.acl.allowed_users,
                    denied_users=payload.acl.denied_users,
                ),
            )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    return IngestResponse(
        doc_id=result.doc_id,
        tenant_id=result.tenant_id,
        chunk_count=result.chunk_count,
        acl_version=result.acl_version,
        message=f"Ingested {result.chunk_count} chunks successfully.",
    )
