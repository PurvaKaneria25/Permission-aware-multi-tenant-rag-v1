"""002_documents_chunks_rls

Creates: documents, chunks tables with pgvector embeddings.
Applies: FORCE ROW LEVEL SECURITY on both tables via a non-owner app_role.

Security architecture:
  - Two separate policies per table: SELECT (full ACL check) and INSERT (tenant check only).
  - FORCE RLS means even the table owner role triggers the policy when connecting
    as app_role. The Postgres superuser / migration role (postgres) bypasses RLS
    when connecting directly — this is intentional and acceptable (migrations run
    outside the request path).
  - The USING clause on SELECT enforces:
      1. tenant_id matches the session variable (hard boundary)
      2. ACL intersection: user's roles OR groups OR user_id is in allowed lists
      3. user_id is NOT in denied_users
  - If any session variable is missing (IS NULL), the USING clause evaluates to
    false → zero rows returned (fail closed).

Revision ID: 002_documents_chunks_rls
Revises: 001_tenants_users_roles
Create Date: 2026-10-22
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID

from alembic import op

revision: str = "002_documents_chunks_rls"
down_revision: str | None = "001_tenants_users_roles"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ------------------------------------------------------------------ #
    # 1. DOCUMENTS TABLE                                                    #
    # ------------------------------------------------------------------ #
    op.create_table(
        "documents",
        sa.Column(
            "id",
            UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("uuid_generate_v4()"),
        ),
        sa.Column(
            "tenant_id",
            UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("title", sa.String(512), nullable=False),
        sa.Column("source", sa.String(1024), nullable=False),
        sa.Column("classification", sa.String(50), nullable=False, server_default="internal"),
        sa.Column("acl", JSONB, nullable=False, server_default="{}"),
        sa.Column("acl_version", sa.Integer, nullable=False, server_default="1"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_documents_tenant_id", "documents", ["tenant_id"])
    op.create_index("ix_documents_source", "documents", ["source"])

    # RLS on documents — row-level tenant isolation for future admin queries
    op.execute("ALTER TABLE documents ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE documents FORCE ROW LEVEL SECURITY")

    op.execute("""
        CREATE POLICY documents_select ON documents
        FOR SELECT
        TO app_role
        USING (
            current_setting('app.tenant_id', true) IS NOT NULL
            AND tenant_id::text = current_setting('app.tenant_id', true)
        )
    """)
    op.execute("""
        CREATE POLICY documents_insert ON documents
        FOR INSERT
        TO app_role
        WITH CHECK (
            current_setting('app.tenant_id', true) IS NOT NULL
            AND tenant_id::text = current_setting('app.tenant_id', true)
        )
    """)
    op.execute("""
        CREATE POLICY documents_update ON documents
        FOR UPDATE
        TO app_role
        USING (
            current_setting('app.tenant_id', true) IS NOT NULL
            AND tenant_id::text = current_setting('app.tenant_id', true)
        )
        WITH CHECK (
            current_setting('app.tenant_id', true) IS NOT NULL
            AND tenant_id::text = current_setting('app.tenant_id', true)
        )
    """)
    op.execute("""
        CREATE POLICY documents_delete ON documents
        FOR DELETE
        TO app_role
        USING (
            current_setting('app.tenant_id', true) IS NOT NULL
            AND tenant_id::text = current_setting('app.tenant_id', true)
        )
    """)

    # ------------------------------------------------------------------ #
    # 2. CHUNKS TABLE                                                       #
    # ------------------------------------------------------------------ #
    op.create_table(
        "chunks",
        sa.Column(
            "id",
            UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("uuid_generate_v4()"),
        ),
        sa.Column(
            "doc_id",
            UUID(as_uuid=True),
            sa.ForeignKey("documents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "tenant_id",
            UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("chunk_index", sa.Integer, nullable=False),
        sa.Column("text", sa.Text, nullable=False),
        # pgvector column — dimension is set at migration time from EMBEDDING_DIM.
        # ⚠ Changing this after data is loaded requires ALTER COLUMN (costly) or
        #   a full table rebuild. Pick your model before first production migration.
        sa.Column("embedding", sa.Text, nullable=False),  # placeholder; see below
        sa.Column("source", sa.String(1024), nullable=False),
        sa.Column("classification", sa.String(50), nullable=False, server_default="internal"),
        # Denormalized ACL arrays — copied from parent document at ingestion.
        sa.Column("allowed_roles", ARRAY(sa.String(100)), nullable=False, server_default="{}"),
        sa.Column("allowed_groups", ARRAY(sa.String(100)), nullable=False, server_default="{}"),
        sa.Column("allowed_users", ARRAY(UUID(as_uuid=True)), nullable=False, server_default="{}"),
        sa.Column("denied_users", ARRAY(UUID(as_uuid=True)), nullable=False, server_default="{}"),
        sa.Column("acl_version", sa.Integer, nullable=False, server_default="1"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )

    # Drop the placeholder text column and add the real pgvector column.
    # We do this because SQLAlchemy's op.create_table doesn't support custom types
    # directly in the column list portably.
    op.execute("ALTER TABLE chunks DROP COLUMN embedding")
    op.execute("ALTER TABLE chunks ADD COLUMN embedding vector(1536) NOT NULL")

    op.create_index("ix_chunks_doc_id", "chunks", ["doc_id"])
    op.create_index("ix_chunks_tenant_id", "chunks", ["tenant_id"])

    # IVFFlat index for approximate nearest-neighbor search (created after data load is better,
    # but we define it here so the schema is complete; in production rebuild with CONCURRENTLY).
    op.execute("""
        CREATE INDEX ix_chunks_embedding_cosine
        ON chunks
        USING ivfflat (embedding vector_cosine_ops)
        WITH (lists = 100)
    """)

    # ------------------------------------------------------------------ #
    # 3. CHUNKS RLS — THE CORE SECURITY POLICY                            #
    # ------------------------------------------------------------------ #
    op.execute("ALTER TABLE chunks ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE chunks FORCE ROW LEVEL SECURITY")

    # SELECT policy: full ACL evaluation.
    # Condition breakdown:
    #   A) tenant_id must match current session (hard tenant boundary)
    #   B) user must satisfy at least one positive ACL entry:
    #        B1) user's roles overlap with allowed_roles, OR
    #        B2) user's groups overlap with allowed_groups, OR
    #        B3) user's ID is explicitly in allowed_users
    #   C) user's ID must NOT be in denied_users (explicit deny overrides allow)
    #   D) If any session variable is NULL → no rows (fail closed)
    op.execute("""
        CREATE POLICY chunks_select ON chunks
        FOR SELECT
        TO app_role
        USING (
            -- (D) Fail closed: require session context to be initialized
            current_setting('app.tenant_id', true) IS NOT NULL
            AND current_setting('app.user_id', true) IS NOT NULL

            -- (A) Hard tenant boundary
            AND tenant_id::text = current_setting('app.tenant_id', true)

            -- (B) Positive ACL: role overlap OR group overlap OR explicit user
            AND (
                allowed_roles && current_setting('app.roles', true)::text[]
                OR allowed_groups && current_setting('app.groups', true)::text[]
                OR current_setting('app.user_id', true)::uuid = ANY(allowed_users)
            )

            -- (C) Explicit deny — takes precedence over any allow
            AND NOT (current_setting('app.user_id', true)::uuid = ANY(denied_users))
        )
    """)

    # INSERT policy: only tenant check (role-based ingest auth is at the API layer).
    op.execute("""
        CREATE POLICY chunks_insert ON chunks
        FOR INSERT
        TO app_role
        WITH CHECK (
            current_setting('app.tenant_id', true) IS NOT NULL
            AND tenant_id::text = current_setting('app.tenant_id', true)
        )
    """)

    # UPDATE / DELETE: tenant check only (ACL updates are admin-level operations
    # validated at the FastAPI layer before reaching the DB).
    op.execute("""
        CREATE POLICY chunks_update ON chunks
        FOR UPDATE
        TO app_role
        USING (
            current_setting('app.tenant_id', true) IS NOT NULL
            AND tenant_id::text = current_setting('app.tenant_id', true)
        )
        WITH CHECK (
            current_setting('app.tenant_id', true) IS NOT NULL
            AND tenant_id::text = current_setting('app.tenant_id', true)
        )
    """)
    op.execute("""
        CREATE POLICY chunks_delete ON chunks
        FOR DELETE
        TO app_role
        USING (
            current_setting('app.tenant_id', true) IS NOT NULL
            AND tenant_id::text = current_setting('app.tenant_id', true)
        )
    """)

    # Ensure app_role has DML on new tables
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON documents TO app_role")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON chunks TO app_role")


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS chunks_delete ON chunks")
    op.execute("DROP POLICY IF EXISTS chunks_update ON chunks")
    op.execute("DROP POLICY IF EXISTS chunks_insert ON chunks")
    op.execute("DROP POLICY IF EXISTS chunks_select ON chunks")
    op.execute("DROP POLICY IF EXISTS documents_delete ON documents")
    op.execute("DROP POLICY IF EXISTS documents_update ON documents")
    op.execute("DROP POLICY IF EXISTS documents_insert ON documents")
    op.execute("DROP POLICY IF EXISTS documents_select ON documents")
    op.drop_index("ix_chunks_embedding_cosine", table_name="chunks")
    op.drop_table("chunks")
    op.drop_table("documents")
