"""
Cryptographic hashing module for tamper-evident audit logging.

Uses SHA-256 hash chaining to ensure that:
1. Any modification of a historical record invalidates its hash.
2. Any deletion or insertion breaks the chain linkage (prev_hash -> record_hash).
3. The chain can be mathematically audited offline.
"""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

GENESIS_PREV_HASH: str = "0" * 64


def hash_string(text: str) -> str:
    """Computes standard SHA-256 hex digest of a string."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(obj: Any) -> str:
    """
    Produces deterministic, canonical JSON representation:
    - Sorted keys
    - Minimal whitespace (no indentation, compact separators)
    - Standard UUID/datetime serialization
    """

    def default_serializer(o: Any) -> Any:
        if isinstance(o, UUID):
            return str(o)
        if isinstance(o, datetime):
            return o.astimezone(UTC).isoformat()
        if isinstance(o, set | frozenset):
            return sorted(list(o))
        raise TypeError(f"Object of type {type(o).__name__} is not JSON serializable")

    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        default=default_serializer,
    )


def compute_record_hash(
    *,
    sequence_number: int,
    timestamp: datetime,
    request_id: str,
    tenant_id: UUID | str,
    user_id: UUID | str,
    roles_snapshot: list[str] | set[str],
    groups_snapshot: list[str] | set[str],
    query_hash: str,
    filter_applied: dict[str, Any],
    retrieved_chunks: list[dict[str, Any]],
    retrieved_chunk_ids: list[UUID | str],
    retrieved_doc_ids: list[UUID | str],
    denied_chunk_ids: list[UUID | str],
    model_used: str | None,
    response_hash: str | None,
    prev_hash: str,
) -> str:
    """
    Computes canonical SHA-256 hash of an audit record incorporating all fields
    and the cryptographic previous-hash pointer.
    """
    canonical_payload = {
        "sequence_number": sequence_number,
        "timestamp": timestamp.astimezone(UTC).isoformat(),
        "request_id": request_id,
        "tenant_id": str(tenant_id),
        "user_id": str(user_id),
        "roles_snapshot": sorted(list(roles_snapshot)),
        "groups_snapshot": sorted(list(groups_snapshot)),
        "query_hash": query_hash,
        "filter_applied": filter_applied,
        "retrieved_chunks": retrieved_chunks,
        "retrieved_chunk_ids": sorted([str(cid) for cid in retrieved_chunk_ids]),
        "retrieved_doc_ids": sorted([str(did) for did in retrieved_doc_ids]),
        "denied_chunk_ids": sorted([str(dcid) for dcid in denied_chunk_ids]),
        "model_used": model_used or "",
        "response_hash": response_hash or "",
        "prev_hash": prev_hash,
    }

    serialized = canonical_json(canonical_payload)
    return hash_string(serialized)
