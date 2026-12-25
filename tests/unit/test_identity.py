import uuid

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_health_endpoint(async_client: AsyncClient) -> None:
    response = await async_client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"


@pytest.mark.asyncio
async def test_unauthenticated_request_rejected(async_client: AsyncClient) -> None:
    # Request without any Authorization header must fail closed with 401
    response = await async_client.get("/auth/me")
    assert response.status_code == 401
    assert "detail" in response.json()


@pytest.mark.asyncio
async def test_authenticated_identity_injection(
    async_client: AsyncClient,
    valid_token: str,
    test_tenant_id: uuid.UUID,
    test_user_id: uuid.UUID,
) -> None:
    # Request with valid Bearer token should extract IdentityContext
    headers = {"Authorization": f"Bearer {valid_token}"}
    response = await async_client.get("/auth/me", headers=headers)
    assert response.status_code == 200
    data = response.json()

    assert data["tenant_id"] == str(test_tenant_id)
    assert data["user_id"] == str(test_user_id)
    assert set(data["roles"]) == {"analyst", "viewer"}
    assert set(data["groups"]) == {"finance"}
    assert data["email"] == "analyst@tenant-a.com"


@pytest.mark.asyncio
async def test_expired_token_rejected_at_api(
    async_client: AsyncClient,
    expired_token: str,
) -> None:
    headers = {"Authorization": f"Bearer {expired_token}"}
    response = await async_client.get("/auth/me", headers=headers)
    assert response.status_code == 401
    assert "expired" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_forged_token_rejected_at_api(
    async_client: AsyncClient,
    tampered_secret_token: str,
) -> None:
    headers = {"Authorization": f"Bearer {tampered_secret_token}"}
    response = await async_client.get("/auth/me", headers=headers)
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_role_enforcement_authorized(
    async_client: AsyncClient,
    admin_token: str,
) -> None:
    headers = {"Authorization": f"Bearer {admin_token}"}
    response = await async_client.get("/admin/test-role", headers=headers)
    assert response.status_code == 200
    assert "Welcome admin" in response.json()["message"]


@pytest.mark.asyncio
async def test_role_enforcement_forbidden_for_non_admin(
    async_client: AsyncClient,
    valid_token: str,
) -> None:
    # valid_token has 'analyst' and 'viewer' roles, not 'admin'
    headers = {"Authorization": f"Bearer {valid_token}"}
    response = await async_client.get("/admin/test-role", headers=headers)
    assert response.status_code == 403
    assert "lacks required role" in response.json()["detail"]
