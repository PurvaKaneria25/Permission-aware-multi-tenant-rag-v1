from uuid import UUID

import jwt
from jwt.exceptions import ExpiredSignatureError, InvalidTokenError

from app.auth.identity import IdentityContext
from app.config import settings


class AuthenticationError(Exception):
    """Raised when authentication fails."""

    pass


def decode_and_verify_token(token: str) -> IdentityContext:
    """
    Decodes and cryptographically verifies a JWT.
    Enforces that 'tenant_id' and 'sub' (user_id) exist and are valid UUIDs.
    Fails closed: any validation failure immediately raises AuthenticationError.
    """
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
            options={
                "verify_signature": True,
                "verify_exp": True,
                "require": ["exp", "sub", "tenant_id"],
            },
        )
    except ExpiredSignatureError as e:
        raise AuthenticationError("Token has expired") from e
    except InvalidTokenError as e:
        raise AuthenticationError(f"Invalid authentication token: {e}") from e
    except Exception as e:
        raise AuthenticationError("Failed to decode authentication token") from e

    # Extract & validate tenant_id
    raw_tenant_id = payload.get("tenant_id")
    if not raw_tenant_id:
        raise AuthenticationError("Token missing required 'tenant_id' claim")

    try:
        tenant_id = UUID(str(raw_tenant_id))
    except (ValueError, TypeError) as e:
        raise AuthenticationError("Claim 'tenant_id' must be a valid UUID") from e

    # Extract & validate user_id
    raw_user_id = payload.get("sub") or payload.get("user_id")
    if not raw_user_id:
        raise AuthenticationError("Token missing required 'sub' (user_id) claim")

    try:
        user_id = UUID(str(raw_user_id))
    except (ValueError, TypeError) as e:
        raise AuthenticationError("Claim 'sub' (user_id) must be a valid UUID") from e

    # Extract roles and groups (ensure lists/iterables)
    raw_roles = payload.get("roles", [])
    if isinstance(raw_roles, list):
        roles = frozenset(str(r) for r in raw_roles)
    elif isinstance(raw_roles, str):
        roles = frozenset([raw_roles])
    else:
        roles = frozenset()

    raw_groups = payload.get("groups", [])
    if isinstance(raw_groups, list):
        groups = frozenset(str(g) for g in raw_groups)
    elif isinstance(raw_groups, str):
        groups = frozenset([raw_groups])
    else:
        groups = frozenset()

    email = payload.get("email")

    return IdentityContext(
        tenant_id=tenant_id,
        user_id=user_id,
        roles=roles,
        groups=groups,
        email=str(email) if email else None,
    )
