"""
CLI script to cryptographically verify the audit log hash chain in PostgreSQL.

Usage:
    uv run python scripts/verify_audit_chain.py
"""

import asyncio
import sys

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.audit.verifier import verify_database_chain
from app.config import settings


async def main() -> None:
    print("🔒 Starting cryptographic audit log verification...")
    # Use the admin/migration URL or app URL to read the audit log
    engine = create_async_engine(settings.MIGRATION_DATABASE_URL, echo=False)
    Session = async_sessionmaker(engine, expire_on_commit=False)

    try:
        async with Session() as session:
            result = await verify_database_chain(session)

        print("-" * 60)
        print(f"Total audit records analyzed: {result.total_records_checked}")
        if result.is_valid:
            print("✅ HASH CHAIN INTEGRITY: 100% VALID")
            print("No records inserted, deleted, reordered, or modified.")
            sys.exit(0)
        else:
            print("❌ HASH CHAIN INTEGRITY: FAILED / TAMPERED!")
            print(f"Broken at sequence: {result.broken_sequence_number}")
            print(f"Reason: {result.error_reason}")
            sys.exit(1)
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
