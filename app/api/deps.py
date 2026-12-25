from collections.abc import AsyncGenerator, Callable

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.identity import IdentityContext
from app.auth.jwt_handler import AuthenticationError, decode_and_verify_token
from app.db.session import get_db, set_rls_context

security = HTTPBearer(auto_error=False)


async def get_current_identity(
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
) -> IdentityContext:
    """
    FastAPI dependency: derives and verifies identity strictly from the Bearer JWT.
    Fails closed: if token is absent, malformed, expired, or claims are invalid,
    immediately raises 401 Unauthorized.
    """
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        identity = decode_and_verify_token(credentials.credentials)
    except AuthenticationError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e),
            headers={"WWW-Authenticate": "Bearer"},
        ) from e

    return identity


async def get_rls_db_session(
    identity: IdentityContext = Depends(get_current_identity),
    session: AsyncSession = Depends(get_db),
) -> AsyncGenerator[AsyncSession, None]:
    """
    Provides a database session initialized with PostgreSQL SET LOCAL variables
    matching the verified user's IdentityContext.
    """
    await set_rls_context(session, identity)
    yield session


def require_role(required_role: str) -> Callable[[IdentityContext], IdentityContext]:
    """Factory dependency to enforce a specific role requirement."""

    def role_checker(identity: IdentityContext = Depends(get_current_identity)) -> IdentityContext:
        if not identity.has_role(required_role):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"User lacks required role: {required_role}",
            )
        return identity

    return role_checker
