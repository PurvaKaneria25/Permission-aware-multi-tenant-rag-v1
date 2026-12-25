from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, status
from pydantic import BaseModel, Field

from app.api.deps import get_current_identity, require_role
from app.api.v1.audit import router as audit_router
from app.api.v1.ingest import router as ingest_router
from app.api.v1.query import router as query_router
from app.auth.identity import IdentityContext
from app.auth.mock_idp import create_token
from app.config import settings

app = FastAPI(
    title=settings.PROJECT_NAME,
    description="Permission-aware, multi-tenant RAG service with PostgreSQL RLS.",
    version="0.1.0",
)

# Register routers
app.include_router(ingest_router)
app.include_router(query_router)
app.include_router(audit_router)


class HealthResponse(BaseModel):
    status: str
    project: str
    environment: str


class TokenMintRequest(BaseModel):
    tenant_id: UUID
    user_id: UUID
    roles: list[str] = Field(default_factory=list)
    groups: list[str] = Field(default_factory=list)
    email: str | None = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class IdentityResponse(BaseModel):
    tenant_id: UUID
    user_id: UUID
    roles: list[str]
    groups: list[str]
    email: str | None = None


@app.get("/health", response_model=HealthResponse, tags=["System"])
async def health_check() -> HealthResponse:
    return HealthResponse(
        status="ok",
        project=settings.PROJECT_NAME,
        environment=settings.ENVIRONMENT,
    )


@app.post("/auth/token", response_model=TokenResponse, tags=["Auth (Dev/Testing)"])
async def mint_dev_token(payload: TokenMintRequest) -> TokenResponse:
    """
    Mock IdP endpoint to issue signed JWTs for testing multi-tenant & multi-role scenarios.
    Disabled in production.
    """
    if settings.ENVIRONMENT == "production":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Mock IdP is disabled in production",
        )

    token = create_token(
        tenant_id=payload.tenant_id,
        user_id=payload.user_id,
        roles=payload.roles,
        groups=payload.groups,
        email=payload.email,
    )
    return TokenResponse(access_token=token)


@app.get("/auth/me", response_model=IdentityResponse, tags=["Auth"])
async def get_authenticated_identity(
    identity: IdentityContext = Depends(get_current_identity),
) -> IdentityResponse:
    """
    Returns the server-verified identity context extracted from the Bearer JWT.
    Proves identity injection works without client-supplied permission flags.
    """
    return IdentityResponse(
        tenant_id=identity.tenant_id,
        user_id=identity.user_id,
        roles=sorted(list(identity.roles)),
        groups=sorted(list(identity.groups)),
        email=identity.email,
    )


@app.get("/admin/test-role", tags=["Auth"])
async def test_admin_role(
    identity: IdentityContext = Depends(require_role("admin")),
) -> dict[str, str]:
    """Test endpoint that requires the 'admin' role."""
    return {"message": f"Welcome admin user {identity.user_id} of tenant {identity.tenant_id}"}
