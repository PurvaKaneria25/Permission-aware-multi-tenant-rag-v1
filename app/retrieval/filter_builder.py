"""
Server-side retrieval filter builder.

SECURITY INVARIANTS:
1. The client NEVER supplies permissions, roles, groups, or tenant IDs.
2. The filter is constructed strictly and exclusively from a verified IdentityContext.
3. Filtering happens BEFORE results exist, inside the SQL query (pre-filtering).
4. Fail-closed: missing identity context yields a false condition (0 rows returned).
5. Explicit deny takes precedence: user.id in denied_users always blocks retrieval.
"""

from typing import Any

from sqlalchemy import and_, any_, false, not_, or_
from sqlalchemy.sql.elements import BinaryExpression, BooleanClauseList

from app.auth.identity import IdentityContext
from app.db.models.chunk import Chunk


def build_retrieval_filter(
    identity: IdentityContext | None,
) -> BinaryExpression | BooleanClauseList:
    """
    Constructs the SQLAlchemy WHERE clause matching the security formula:

        tenant_id == user.tenant
        AND (allowed_roles ∩ user.roles ≠ ∅
             OR allowed_groups ∩ user.groups ≠ ∅
             OR user.id ∈ allowed_users)
        AND user.id ∉ denied_users

    Evaluates inside PostgreSQL via pgvector and GIN/B-tree index operators.
    Fails closed: returns false() if identity is absent or tenant_id is missing.
    """
    if identity is None or not identity.tenant_id or not identity.user_id:
        return false()

    # 1. Hard tenant boundary
    tenant_clause = Chunk.tenant_id == identity.tenant_id

    # 2. Positive permission criteria (user must satisfy at least one)
    positive_clauses = []

    if identity.roles:
        positive_clauses.append(Chunk.allowed_roles.overlap(list(identity.roles)))

    if identity.groups:
        positive_clauses.append(Chunk.allowed_groups.overlap(list(identity.groups)))

    # Explicit user allowlist check
    positive_clauses.append(identity.user_id == any_(Chunk.allowed_users))

    positive_acl_clause = or_(*positive_clauses)

    # 3. Explicit deny check (denied_users takes absolute precedence)
    not_denied_clause = not_(identity.user_id == any_(Chunk.denied_users))

    # Combine all requirements
    return and_(
        tenant_clause,
        positive_acl_clause,
        not_denied_clause,
    )


def describe_filter(identity: IdentityContext) -> dict[str, Any]:
    """
    Returns a JSON-serializable snapshot of the filter applied to this query.
    Used by the tamper-evident audit logger (Step 4) to record exactly what
    authorization boundaries were active when the query ran.
    """
    return {
        "tenant_id": str(identity.tenant_id),
        "user_id": str(identity.user_id),
        "roles": sorted(list(identity.roles)),
        "groups": sorted(list(identity.groups)),
        "enforced_predicates": [
            "tenant_id_match",
            "role_or_group_overlap_or_user_allow",
            "not_in_denied_users",
        ],
    }
