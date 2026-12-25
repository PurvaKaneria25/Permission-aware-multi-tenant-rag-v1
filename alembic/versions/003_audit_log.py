"""003_audit_log

Creates: audit_log table with SHA-256 hash chaining.
Enforces:
  - Immutable append-only behavior via PostgreSQL trigger (blocks UPDATE & DELETE).
  - FORCE ROW LEVEL SECURITY for tenant isolation on audit log reads.
  - Non-owner role privileges (SELECT, INSERT only; no UPDATE or DELETE).

Revision ID: 003_audit_log
Revises: 002_documents_chunks_rls
Create Date: 2026-10-25
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID

from alembic import op

revision: str = "003_audit_log"
down_revision: str | None = "002_documents_chunks_rls"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "audit_log",
        sa.Column(
            "id",
            UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("uuid_generate_v4()"),
        ),
        sa.Column("sequence_number", sa.BigInteger(), nullable=False),
        sa.Column(
            "timestamp",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("request_id", sa.String(64), nullable=False),
        sa.Column(
            "tenant_id",
            UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "user_id",
            UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "roles_snapshot",
            ARRAY(sa.String(100)),
            nullable=False,
            server_default="{}",
        ),
        sa.Column(
            "groups_snapshot",
            ARRAY(sa.String(100)),
            nullable=False,
            server_default="{}",
        ),
        sa.Column("query_text", sa.Text(), nullable=True),
        sa.Column("query_hash", sa.String(64), nullable=False),
        sa.Column("filter_applied", JSONB, nullable=False, server_default="{}"),
        sa.Column("retrieved_chunks", JSONB, nullable=False, server_default="[]"),
        sa.Column(
            "retrieved_chunk_ids",
            ARRAY(UUID(as_uuid=True)),
            nullable=False,
            server_default="{}",
        ),
        sa.Column(
            "retrieved_doc_ids",
            ARRAY(UUID(as_uuid=True)),
            nullable=False,
            server_default="{}",
        ),
        sa.Column(
            "denied_chunk_ids",
            ARRAY(UUID(as_uuid=True)),
            nullable=False,
            server_default="{}",
        ),
        sa.Column("model_used", sa.String(100), nullable=True),
        sa.Column("response_hash", sa.String(64), nullable=True),
        sa.Column("prev_hash", sa.String(64), nullable=False),
        sa.Column("record_hash", sa.String(64), nullable=False),
    )

    op.create_index("ix_audit_sequence_number", "audit_log", ["sequence_number"], unique=True)
    op.create_index("ix_audit_record_hash", "audit_log", ["record_hash"], unique=True)
    op.create_index("ix_audit_request_id", "audit_log", ["request_id"])
    op.create_index("ix_audit_tenant_id", "audit_log", ["tenant_id"])
    op.create_index("ix_audit_user_id", "audit_log", ["user_id"])
    op.create_index("ix_audit_timestamp", "audit_log", ["timestamp"])
    op.create_index("ix_audit_query_hash", "audit_log", ["query_hash"])
    op.create_index("ix_audit_tenant_timestamp", "audit_log", ["tenant_id", "timestamp"])
    op.create_index("ix_audit_tenant_user", "audit_log", ["tenant_id", "user_id"])

    # GIN index for fast "who saw doc X?" array lookup
    op.execute(
        "CREATE INDEX ix_audit_retrieved_doc_ids_gin ON audit_log USING GIN (retrieved_doc_ids)"
    )

    # ------------------------------------------------------------------ #
    # IMMUTABLE APPEND-ONLY TRIGGER                                       #
    # ------------------------------------------------------------------ #
    op.execute("""
        CREATE OR REPLACE FUNCTION trg_fn_audit_log_immutable()
        RETURNS TRIGGER AS $$
        BEGIN
            RAISE EXCEPTION 'Audit log entries are immutable and append-only. UPDATE and DELETE operations are forbidden.';
        END;
        $$ LANGUAGE plpgsql;
    """)

    op.execute("""
        CREATE TRIGGER trg_audit_log_immutable
        BEFORE UPDATE OR DELETE ON audit_log
        FOR EACH ROW
        EXECUTE FUNCTION trg_fn_audit_log_immutable();
    """)

    # ------------------------------------------------------------------ #
    # RLS ON AUDIT LOG                                                   #
    # ------------------------------------------------------------------ #
    op.execute("ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE audit_log FORCE ROW LEVEL SECURITY")

    op.execute("""
        CREATE POLICY audit_log_select ON audit_log
        FOR SELECT
        TO app_role
        USING (
            current_setting('app.tenant_id', true) IS NOT NULL
            AND tenant_id::text = current_setting('app.tenant_id', true)
        )
    """)

    op.execute("""
        CREATE POLICY audit_log_insert ON audit_log
        FOR INSERT
        TO app_role
        WITH CHECK (
            current_setting('app.tenant_id', true) IS NOT NULL
            AND tenant_id::text = current_setting('app.tenant_id', true)
        )
    """)

    # Grant only SELECT and INSERT on audit_log to app_role (no UPDATE or DELETE)
    op.execute("GRANT SELECT, INSERT ON audit_log TO app_role")


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_audit_log_immutable ON audit_log")
    op.execute("DROP FUNCTION IF EXISTS trg_fn_audit_log_immutable()")
    op.execute("DROP POLICY IF EXISTS audit_log_insert ON audit_log")
    op.execute("DROP POLICY IF EXISTS audit_log_select ON audit_log")
    op.execute("DROP INDEX IF EXISTS ix_audit_retrieved_doc_ids_gin")
    op.drop_table("audit_log")
