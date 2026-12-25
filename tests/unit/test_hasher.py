"""Unit tests for cryptographic hasher."""

import uuid
from datetime import UTC, datetime

from app.audit.hasher import GENESIS_PREV_HASH, canonical_json, compute_record_hash, hash_string


def test_canonical_json_key_order_independence() -> None:
    dict1 = {"b": 2, "a": 1, "c": [3, 2, 1]}
    dict2 = {"a": 1, "c": [3, 2, 1], "b": 2}
    assert canonical_json(dict1) == canonical_json(dict2)


def test_compute_record_hash_deterministic() -> None:
    now = datetime.now(UTC)
    t_id = uuid.uuid4()
    u_id = uuid.uuid4()
    args = {
        "sequence_number": 1,
        "timestamp": now,
        "request_id": "req-123",
        "tenant_id": t_id,
        "user_id": u_id,
        "roles_snapshot": ["admin"],
        "groups_snapshot": ["it"],
        "query_hash": hash_string("test query"),
        "filter_applied": {"tenant_id": str(t_id)},
        "retrieved_chunks": [],
        "retrieved_chunk_ids": [],
        "retrieved_doc_ids": [],
        "denied_chunk_ids": [],
        "model_used": None,
        "response_hash": None,
        "prev_hash": GENESIS_PREV_HASH,
    }

    hash1 = compute_record_hash(**args)
    hash2 = compute_record_hash(**args)
    assert hash1 == hash2
    assert len(hash1) == 64


def test_compute_record_hash_sensitive_to_any_field_change() -> None:
    now = datetime.now(UTC)
    t_id = uuid.uuid4()
    u_id = uuid.uuid4()
    base_args = {
        "sequence_number": 1,
        "timestamp": now,
        "request_id": "req-123",
        "tenant_id": t_id,
        "user_id": u_id,
        "roles_snapshot": ["admin"],
        "groups_snapshot": ["it"],
        "query_hash": hash_string("test query"),
        "filter_applied": {"tenant_id": str(t_id)},
        "retrieved_chunks": [],
        "retrieved_chunk_ids": [],
        "retrieved_doc_ids": [],
        "denied_chunk_ids": [],
        "model_used": None,
        "response_hash": None,
        "prev_hash": GENESIS_PREV_HASH,
    }

    base_hash = compute_record_hash(**base_args)

    # 1. Tampering with retrieved_doc_ids
    tampered_docs = {**base_args, "retrieved_doc_ids": [uuid.uuid4()]}
    assert compute_record_hash(**tampered_docs) != base_hash

    # 2. Tampering with roles_snapshot
    tampered_roles = {**base_args, "roles_snapshot": ["intern"]}
    assert compute_record_hash(**tampered_roles) != base_hash

    # 3. Tampering with sequence_number
    tampered_seq = {**base_args, "sequence_number": 2}
    assert compute_record_hash(**tampered_seq) != base_hash

    # 4. Tampering with prev_hash
    tampered_prev = {**base_args, "prev_hash": "f" * 64}
    assert compute_record_hash(**tampered_prev) != base_hash
