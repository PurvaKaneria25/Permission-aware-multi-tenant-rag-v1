from collections.abc import AsyncGenerator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.auth.identity import IdentityContext
from app.config import settings

# Engine for the application runtime (connects as non-owner app_role)
engine = create_async_engine(
    settings.DATABASE_URL,
    echo=settings.DEBUG,
    pool_pre_ping=True,
)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Dependency for obtaining an asynchronous database session."""
    async with AsyncSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()


async def set_rls_context(session: AsyncSession, identity: IdentityContext) -> None:
    """
    Sets PostgreSQL session-local variables for Row-Level Security (RLS).
    CRITICAL SECURITY INVARIANT:
    Using 'SET LOCAL' ensures these variables are scoped strictly to the current
    database transaction and are automatically purged when the transaction ends (commit or rollback).
    This guarantees that pooled connections cannot leak another user's identity context.
    """

    # PostgreSQL array literals formatting: '{val1,val2}'
    def format_pg_array(items: frozenset[str]) -> str:
        escaped = [item.replace("'", "''").replace("\\", "\\\\") for item in items]
        return "{" + ",".join(escaped) + "}"

    roles_str = format_pg_array(identity.roles)
    groups_str = format_pg_array(identity.groups)

    await session.execute(
        text("SET LOCAL app.tenant_id = :tenant_id"),
        {"tenant_id": str(identity.tenant_id)},
    )
    await session.execute(
        text("SET LOCAL app.user_id = :user_id"),
        {"user_id": str(identity.user_id)},
    )
    await session.execute(
        text("SET LOCAL app.roles = :roles"),
        {"roles": roles_str},
    )
    await session.execute(
        text("SET LOCAL app.groups = :groups"),
        {"groups": groups_str},
    )
