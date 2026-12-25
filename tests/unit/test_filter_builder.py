"""Unit tests for retrieval filter_builder."""

import uuid

from sqlalchemy.dialects import postgresql

from app.auth.identity import IdentityContext
from app.retrieval.filter_builder import build_retrieval_filter, describe_filter


def test_filter_compiles_postgres_sql() -> None:
    tenant_id = uuid.uuid4()
    user_id = uuid.uuid4()
    identity = IdentityContext(
        tenant_id=tenant_id,
        user_id=user_id,
        roles=frozenset({"analyst", "viewer"}),
        groups=frozenset({"finance"}),
    )

    clause = build_retrieval_filter(identity)
    sql_str = str(clause.compile(dialect=postgresql.dialect()))

    # Verify hard tenant boundary
    assert "chunks.tenant_id =" in sql_str
    # Verify role overlap operator (&&)
    assert "chunks.allowed_roles &&" in sql_str
    # Verify group overlap operator (&&)
    assert "chunks.allowed_groups &&" in sql_str
    # Verify allowed users check
    assert "= ANY (chunks.allowed_users)" in sql_str
    # Verify denied users check (NOT ANY)
    assert "NOT" in sql_str
    assert "= ANY (chunks.denied_users)" in sql_str


def test_filter_fails_closed_on_none_identity() -> None:
    clause = build_retrieval_filter(None)
    sql_str = str(clause.compile(dialect=postgresql.dialect()))
    assert "false" in sql_str.lower()


def test_filter_handles_empty_roles_and_groups() -> None:
    tenant_id = uuid.uuid4()
    user_id = uuid.uuid4()
    identity = IdentityContext(
        tenant_id=tenant_id,
        user_id=user_id,
        roles=frozenset(),
        groups=frozenset(),
    )

    clause = build_retrieval_filter(identity)
    sql_str = str(clause.compile(dialect=postgresql.dialect()))

    # Should not include empty overlap expressions
    assert "chunks.allowed_roles &&" not in sql_str
    assert "chunks.allowed_groups &&" not in sql_str
    # But MUST include user allow and deny check
    assert "= ANY (chunks.allowed_users)" in sql_str
    assert "= ANY (chunks.denied_users)" in sql_str


def test_describe_filter_returns_serializable_dict() -> None:
    tenant_id = uuid.uuid4()
    user_id = uuid.uuid4()
    identity = IdentityContext(
        tenant_id=tenant_id,
        user_id=user_id,
        roles=frozenset({"admin"}),
        groups=frozenset({"security"}),
    )

    summary = describe_filter(identity)
    assert summary["tenant_id"] == str(tenant_id)
    assert summary["user_id"] == str(user_id)
    assert summary["roles"] == ["admin"]
    assert summary["groups"] == ["security"]
    assert "enforced_predicates" in summary
