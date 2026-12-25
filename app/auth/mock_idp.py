from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import jwt

from app.config import settings


def create_token(
    tenant_id: str | UUID,
    user_id: str | UUID,
    roles: list[str] | set[str] | None = None,
    groups: list[str] | set[str] | None = None,
    email: str | None = None,
    expires_delta: timedelta | None = None,
    custom_claims: dict[str, Any] | None = None,
    secret_key: str | None = None,
    algorithm: str | None = None,
) -> str:
    """
    Utility for minting signed JWT tokens.
    Used for integration tests, security tests, and local development.
    """
    now = datetime.now(UTC)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    payload: dict[str, Any] = {
        "sub": str(user_id),
        "tenant_id": str(tenant_id),
        "roles": list(roles) if roles else [],
        "groups": list(groups) if groups else [],
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }

    if email:
        payload["email"] = email

    if custom_claims:
        payload.update(custom_claims)

    key = secret_key or settings.JWT_SECRET_KEY
    alg = algorithm or settings.JWT_ALGORITHM

    return jwt.encode(payload, key, algorithm=alg)
