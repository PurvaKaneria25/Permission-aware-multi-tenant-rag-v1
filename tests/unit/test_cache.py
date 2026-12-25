"""Unit tests for ScopedRetrievalCache."""

import uuid

from app.auth.identity import IdentityContext
from app.retrieval.cache import ScopedRetrievalCache


def make_identity(
    tenant_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
    roles: set[str] | None = None,
    groups: set[str] | None = None,
) -> IdentityContext:
    return IdentityContext(
        tenant_id=tenant_id or uuid.uuid4(),
        user_id=user_id or uuid.uuid4(),
        roles=frozenset(roles or {"viewer"}),
        groups=frozenset(groups or set()),
    )


def test_different_tenants_generate_distinct_cache_keys() -> None:
    cache = ScopedRetrievalCache()
    query = "confidential financial revenue"

    user_id = uuid.uuid4()
    id_tenant_a = make_identity(tenant_id=uuid.uuid4(), user_id=user_id, roles={"finance"})
    id_tenant_b = make_identity(tenant_id=uuid.uuid4(), user_id=user_id, roles={"finance"})

    key_a = cache.compute_cache_key(id_tenant_a, query)
    key_b = cache.compute_cache_key(id_tenant_b, query)

    assert key_a != key_b
    assert str(id_tenant_a.tenant_id) in key_a
    assert str(id_tenant_b.tenant_id) in key_b


def test_different_roles_generate_distinct_cache_keys() -> None:
    cache = ScopedRetrievalCache()
    query = "employee compensation packages"
    tenant_id = uuid.uuid4()
    user_id = uuid.uuid4()

    id_admin = make_identity(tenant_id=tenant_id, user_id=user_id, roles={"admin"})
    id_intern = make_identity(tenant_id=tenant_id, user_id=user_id, roles={"intern"})

    key_admin = cache.compute_cache_key(id_admin, query)
    key_intern = cache.compute_cache_key(id_intern, query)

    assert key_admin != key_intern


def test_different_users_generate_distinct_cache_keys() -> None:
    cache = ScopedRetrievalCache()
    query = "project roadmap"
    tenant_id = uuid.uuid4()

    id_alice = make_identity(tenant_id=tenant_id, user_id=uuid.uuid4(), roles={"dev"})
    id_bob = make_identity(tenant_id=tenant_id, user_id=uuid.uuid4(), roles={"dev"})

    key_alice = cache.compute_cache_key(id_alice, query)
    key_bob = cache.compute_cache_key(id_bob, query)

    assert key_alice != key_bob


def test_cache_hit_and_miss() -> None:
    cache = ScopedRetrievalCache()
    identity = make_identity()
    query = "operating margins"

    assert cache.get(identity, query) is None

    cache.set(identity, query, ["chunk1", "chunk2"])
    assert cache.get(identity, query) == ["chunk1", "chunk2"]


def test_cache_expiration() -> None:
    cache = ScopedRetrievalCache()
    identity = make_identity()
    query = "transient data"

    # Set with negative TTL so it is already expired
    cache.set(identity, query, ["chunk"], ttl_seconds=-1)
    assert cache.get(identity, query) is None


def test_invalidate_tenant() -> None:
    cache = ScopedRetrievalCache()
    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()

    id_a = make_identity(tenant_id=tenant_a)
    id_b = make_identity(tenant_id=tenant_b)

    cache.set(id_a, "query", ["result_a"])
    cache.set(id_b, "query", ["result_b"])

    count = cache.invalidate_tenant(tenant_a)
    assert count == 1
    assert cache.get(id_a, "query") is None
    assert cache.get(id_b, "query") == ["result_b"]
