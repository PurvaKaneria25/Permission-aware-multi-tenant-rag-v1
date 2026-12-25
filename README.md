# Permission-Aware Multi-Tenant RAG Service

A multi-tenant Retrieval-Augmented Generation (RAG) backend engineered to prevent cross-tenant and cross-role data leakage by design using PostgreSQL Row-Level Security (RLS) and cryptographically verifiable audit logging.

## Security Architecture Principles
1. **Pre-filter inside vector query**: Filtering occurs before candidate retrieval, never in application post-filtering.
2. **Fail closed**: Missing tokens, expired claims, or invalid filters yield empty results or 401/403.
3. **Tenant boundary via RLS**: Hard boundary enforced via `FORCE ROW LEVEL SECURITY` with a dedicated non-owner role (`app_role`).
4. **Client never supplies permissions**: Claims are derived strictly server-side from verified JWTs.
5. **Tamper-evident audit trail**: Append-only log with SHA-256 hash chaining.
