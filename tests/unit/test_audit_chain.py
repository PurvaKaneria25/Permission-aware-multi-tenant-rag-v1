"""Unit tests for audit log hash chain verification."""

import uuid
from datetime import UTC, datetime

from app.audit.hasher import GENESIS_PREV_HASH, compute_record_hash, hash_string
from app.audit.verifier import verify_chain_in_memory
from app.db.models.audit import AuditRecord


def create_record(
    seq: int,
    prev_hash: str,
    tenant_id: uuid.UUID,
    user_id: uuid.UUID,
    roles: list[str],
    query: str,
) -> AuditRecord:
    now = datetime.now(UTC)
    q_hash = hash_string(query)
    rec_hash = compute_record_hash(
        sequence_number=seq,
        timestamp=now,
        request_id=f"req-{seq}",
        tenant_id=tenant_id,
        user_id=user_id,
        roles_snapshot=roles,
        groups_snapshot=[],
        query_hash=q_hash,
        filter_applied={"tenant_id": str(tenant_id)},
        retrieved_chunks=[],
        retrieved_chunk_ids=[],
        retrieved_doc_ids=[],
        denied_chunk_ids=[],
        model_used=None,
        response_hash=None,
        prev_hash=prev_hash,
    )

    rec = AuditRecord(
        sequence_number=seq,
        timestamp=now,
        request_id=f"req-{seq}",
        tenant_id=tenant_id,
        user_id=user_id,
        roles_snapshot=roles,
        groups_snapshot=[],
        query_text=query,
        query_hash=q_hash,
        filter_applied={"tenant_id": str(tenant_id)},
        retrieved_chunks=[],
        retrieved_chunk_ids=[],
        retrieved_doc_ids=[],
        denied_chunk_ids=[],
        prev_hash=prev_hash,
        record_hash=rec_hash,
    )
    return rec


def test_valid_chain_verifies_successfully() -> None:
    t_id = uuid.uuid4()
    u_id = uuid.uuid4()

    r1 = create_record(1, GENESIS_PREV_HASH, t_id, u_id, ["admin"], "q1")
    r2 = create_record(2, r1.record_hash, t_id, u_id, ["analyst"], "q2")
    r3 = create_record(3, r2.record_hash, t_id, u_id, ["viewer"], "q3")

    result = verify_chain_in_memory([r1, r2, r3])
    assert result.is_valid is True
    assert result.total_records_checked == 3
    assert result.broken_sequence_number is None


def test_tampered_record_content_detected() -> None:
    t_id = uuid.uuid4()
    u_id = uuid.uuid4()

    r1 = create_record(1, GENESIS_PREV_HASH, t_id, u_id, ["admin"], "q1")
    r2 = create_record(2, r1.record_hash, t_id, u_id, ["analyst"], "q2")
    r3 = create_record(3, r2.record_hash, t_id, u_id, ["viewer"], "q3")

    # Attacker stealthily modifies roles on record 2
    r2.roles_snapshot = ["intern"]

    result = verify_chain_in_memory([r1, r2, r3])
    assert result.is_valid is False
    assert result.broken_sequence_number == 2
    assert "Tampered record content" in result.error_reason


def test_broken_prev_hash_detected() -> None:
    t_id = uuid.uuid4()
    u_id = uuid.uuid4()

    r1 = create_record(1, GENESIS_PREV_HASH, t_id, u_id, ["admin"], "q1")
    r2 = create_record(2, r1.record_hash, t_id, u_id, ["analyst"], "q2")
    r3 = create_record(3, r2.record_hash, t_id, u_id, ["viewer"], "q3")

    # Attacker breaks linkage
    r2.prev_hash = "deadbeef" * 8

    result = verify_chain_in_memory([r1, r2, r3])
    assert result.is_valid is False
    assert result.broken_sequence_number == 2
    assert "Broken prev_hash link" in result.error_reason


def test_deleted_record_causes_sequence_gap() -> None:
    t_id = uuid.uuid4()
    u_id = uuid.uuid4()

    r1 = create_record(1, GENESIS_PREV_HASH, t_id, u_id, ["admin"], "q1")
    r2 = create_record(2, r1.record_hash, t_id, u_id, ["analyst"], "q2")
    r3 = create_record(3, r2.record_hash, t_id, u_id, ["viewer"], "q3")

    # Attacker deletes record 2 from the log
    result = verify_chain_in_memory([r1, r3])
    assert result.is_valid is False
    assert result.broken_sequence_number == 3
    assert "Sequence discontinuity" in result.error_reason
