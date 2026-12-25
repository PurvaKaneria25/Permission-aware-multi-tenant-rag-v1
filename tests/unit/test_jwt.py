import uuid
from datetime import timedelta

import pytest

from app.auth.jwt_handler import AuthenticationError, decode_and_verify_token
from app.auth.mock_idp import create_token


def test_valid_token_decoding(test_tenant_id: uuid.UUID, test_user_id: uuid.UUID) -> None:
    token = create_token(
        tenant_id=test_tenant_id,
        user_id=test_user_id,
        roles=["analyst", "viewer"],
        groups=["finance"],
        email="user@example.com",
    )
    identity = decode_and_verify_token(token)

    assert identity.tenant_id == test_tenant_id
    assert identity.user_id == test_user_id
    assert identity.roles == frozenset({"analyst", "viewer"})
    assert identity.groups == frozenset({"finance"})
    assert identity.email == "user@example.com"
    assert identity.has_role("analyst") is True
    assert identity.has_role("admin") is False
    assert identity.has_group("finance") is True


def test_expired_token_rejected(test_tenant_id: uuid.UUID, test_user_id: uuid.UUID) -> None:
    token = create_token(
        tenant_id=test_tenant_id,
        user_id=test_user_id,
        expires_delta=timedelta(seconds=-1),
    )
    with pytest.raises(AuthenticationError, match="Token has expired"):
        decode_and_verify_token(token)


def test_tampered_signature_rejected(test_tenant_id: uuid.UUID, test_user_id: uuid.UUID) -> None:
    token = create_token(
        tenant_id=test_tenant_id,
        user_id=test_user_id,
        secret_key="attacker_secret_key_used_to_forge_claims_12345678",
    )
    with pytest.raises(AuthenticationError, match="Invalid authentication token"):
        decode_and_verify_token(token)


def test_missing_tenant_id_fails_closed(test_user_id: uuid.UUID) -> None:
    # Deliberately construct a payload missing tenant_id
    token = create_token(
        tenant_id="",
        user_id=test_user_id,
        custom_claims={"tenant_id": None},
    )
    with pytest.raises(AuthenticationError, match="(?i)missing.*tenant_id"):
        decode_and_verify_token(token)


def test_missing_user_id_fails_closed(test_tenant_id: uuid.UUID) -> None:
    # Deliberately construct a payload missing sub/user_id
    token = create_token(
        tenant_id=test_tenant_id,
        user_id="",
        custom_claims={"sub": None},
    )
    with pytest.raises(AuthenticationError, match="(?i)missing.*sub"):
        decode_and_verify_token(token)


def test_invalid_uuid_claim_fails_closed(test_tenant_id: uuid.UUID) -> None:
    token = create_token(
        tenant_id=test_tenant_id,
        user_id="not-a-valid-uuid-string",
    )
    with pytest.raises(AuthenticationError, match="must be a valid UUID"):
        decode_and_verify_token(token)


def test_empty_roles_and_groups_default_cleanly(
    test_tenant_id: uuid.UUID, test_user_id: uuid.UUID
) -> None:
    token = create_token(
        tenant_id=test_tenant_id,
        user_id=test_user_id,
        roles=None,
        groups=None,
    )
    identity = decode_and_verify_token(token)
    assert identity.roles == frozenset()
    assert identity.groups == frozenset()
