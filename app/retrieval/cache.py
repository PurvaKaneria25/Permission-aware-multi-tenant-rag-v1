"""
Scoped Retrieval Cache.

SECURITY INVARIANT:
Cache keys MUST be strictly scoped by:
1. tenant_id (prevents cross-tenant cache contamination)
2. permission fingerprint (roles + groups + user_id)
3. query hash (normalized text)

An intern querying "confidential financial report" MUST NEVER receive a cached
result that was previously populated by a finance director.
"""

import hashlib
import time
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from app.auth.identity import IdentityContext


@dataclass
class CacheEntry:
    value: Any
    expires_at: float
    tenant_id: UUID


class ScopedRetrievalCache:
    """
    In-memory scoped cache with TTL and tenant invalidation support.
    """

    def __init__(self, default_ttl_seconds: int = 300) -> None:
        self.default_ttl = default_ttl_seconds
        self._store: dict[str, CacheEntry] = {}

    def compute_permission_fingerprint(self, identity: IdentityContext) -> str:
        """
        Computes a cryptographic fingerprint of the user's complete permission set.
        Includes user_id to respect user-level ACLs (allowed_users / denied_users).
        """
        payload = (
            f"roles={','.join(sorted(identity.roles))};"
            f"groups={','.join(sorted(identity.groups))};"
            f"user={identity.user_id}"
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]

    def compute_cache_key(self, identity: IdentityContext, query: str) -> str:
        """
        Creates a permission-scoped cache key.
        Format: `rag:{tenant_id}:{perm_fingerprint}:{query_hash}`
        """
        perm_hash = self.compute_permission_fingerprint(identity)
        query_hash = hashlib.sha256(query.strip().lower().encode("utf-8")).hexdigest()[:16]
        return f"rag:{identity.tenant_id}:{perm_hash}:{query_hash}"

    def get(self, identity: IdentityContext, query: str) -> Any | None:
        """
        Retrieves a cached entry if it exists, belongs to the caller's tenant,
        and has not expired.
        """
        key = self.compute_cache_key(identity, query)
        entry = self._store.get(key)
        if entry is None:
            return None

        # Double check tenant boundary invariant
        if entry.tenant_id != identity.tenant_id:
            # Security anomaly: key collision across tenants
            self._store.pop(key, None)
            return None

        if time.time() > entry.expires_at:
            self._store.pop(key, None)
            return None

        return entry.value

    def set(
        self,
        identity: IdentityContext,
        query: str,
        value: Any,
        ttl_seconds: int | None = None,
    ) -> None:
        """Stores a query result scoped to the caller's tenant and permission set."""
        key = self.compute_cache_key(identity, query)
        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl
        self._store[key] = CacheEntry(
            value=value,
            expires_at=time.time() + ttl,
            tenant_id=identity.tenant_id,
        )

    def invalidate_tenant(self, tenant_id: UUID) -> int:
        """
        Purges all cached query entries for a specific tenant.
        Used when permissions or documents for that tenant change.
        """
        keys_to_delete = [k for k, v in self._store.items() if v.tenant_id == tenant_id]
        for k in keys_to_delete:
            self._store.pop(k, None)
        return len(keys_to_delete)

    def clear(self) -> None:
        """Wipes the entire cache."""
        self._store.clear()


# Global in-memory cache singleton
retrieval_cache = ScopedRetrievalCache()
