import uuid
from collections.abc import AsyncGenerator
from datetime import timedelta

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.auth.mock_idp import create_token
from app.main import app


@pytest.fixture
def test_tenant_id() -> uuid.UUID:
    return uuid.uuid4()


@pytest.fixture
def other_tenant_id() -> uuid.UUID:
    return uuid.uuid4()


@pytest.fixture
def test_user_id() -> uuid.UUID:
    return uuid.uuid4()


@pytest.fixture
def other_user_id() -> uuid.UUID:
    return uuid.uuid4()


@pytest.fixture
def valid_token(test_tenant_id: uuid.UUID, test_user_id: uuid.UUID) -> str:
    return create_token(
        tenant_id=test_tenant_id,
        user_id=test_user_id,
        roles=["analyst", "viewer"],
        groups=["finance"],
        email="analyst@tenant-a.com",
    )


@pytest.fixture
def admin_token(test_tenant_id: uuid.UUID, test_user_id: uuid.UUID) -> str:
    return create_token(
        tenant_id=test_tenant_id,
        user_id=test_user_id,
        roles=["admin"],
        groups=["security"],
        email="admin@tenant-a.com",
    )


@pytest.fixture
def expired_token(test_tenant_id: uuid.UUID, test_user_id: uuid.UUID) -> str:
    return create_token(
        tenant_id=test_tenant_id,
        user_id=test_user_id,
        roles=["viewer"],
        expires_delta=timedelta(minutes=-5),
    )


@pytest.fixture
def tampered_secret_token(test_tenant_id: uuid.UUID, test_user_id: uuid.UUID) -> str:
    return create_token(
        tenant_id=test_tenant_id,
        user_id=test_user_id,
        secret_key="attacker_different_secret_key_that_should_fail!",
    )


@pytest_asyncio.fixture
async def async_client() -> AsyncGenerator[AsyncClient, None]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client
