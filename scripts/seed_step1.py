import asyncio

from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.auth.mock_idp import create_token
from app.config import settings
from app.db.models.tenant import Group, Role, Tenant, User, UserGroup, UserRole

# Seed engine connects using the migration / admin connection
admin_engine = create_async_engine(settings.MIGRATION_DATABASE_URL, echo=False)
AdminSession = async_sessionmaker(admin_engine, expire_on_commit=False)


async def seed_data() -> None:
    print("🌱 Seeding Step 1 initial tenants, users, and roles...")

    async with AdminSession() as session:
        # Check if already seeded
        result = await session.execute(select(Tenant).where(Tenant.name == "Acme Corp"))
        if result.scalar_one_or_none():
            print("⚠️ Database already seeded.")
            return

        # 1. Tenant A: Acme Corp
        tenant_a = Tenant(name="Acme Corp")
        session.add(tenant_a)
        await session.flush()

        role_admin_a = Role(tenant_id=tenant_a.id, name="admin")
        role_analyst_a = Role(tenant_id=tenant_a.id, name="analyst")
        group_finance_a = Group(tenant_id=tenant_a.id, name="finance")
        session.add_all([role_admin_a, role_analyst_a, group_finance_a])
        await session.flush()

        alice = User(tenant_id=tenant_a.id, email="alice@acme.com")
        bob = User(tenant_id=tenant_a.id, email="bob@acme.com")
        session.add_all([alice, bob])
        await session.flush()

        session.add_all(
            [
                UserRole(user_id=alice.id, role_id=role_admin_a.id, tenant_id=tenant_a.id),
                UserRole(user_id=bob.id, role_id=role_analyst_a.id, tenant_id=tenant_a.id),
                UserGroup(user_id=bob.id, group_id=group_finance_a.id, tenant_id=tenant_a.id),
            ]
        )

        # 2. Tenant B: Globex Corp (Isolated Competitor)
        tenant_b = Tenant(name="Globex Corp")
        session.add(tenant_b)
        await session.flush()

        role_admin_b = Role(tenant_id=tenant_b.id, name="admin")
        session.add(role_admin_b)
        await session.flush()

        charlie = User(tenant_id=tenant_b.id, email="charlie@globex.com")
        session.add(charlie)
        await session.flush()

        session.add(UserRole(user_id=charlie.id, role_id=role_admin_b.id, tenant_id=tenant_b.id))

        await session.commit()

        print("\n✅ Seed complete! Sample test tokens:")
        print("--------------------------------------------------------------------------------")
        token_alice = create_token(
            tenant_id=tenant_a.id,
            user_id=alice.id,
            roles=["admin"],
            groups=[],
            email="alice@acme.com",
        )
        print(f"Alice (Acme - Admin):\n{token_alice}\n")

        token_bob = create_token(
            tenant_id=tenant_a.id,
            user_id=bob.id,
            roles=["analyst"],
            groups=["finance"],
            email="bob@acme.com",
        )
        print(f"Bob (Acme - Analyst/Finance):\n{token_bob}\n")

        token_charlie = create_token(
            tenant_id=tenant_b.id,
            user_id=charlie.id,
            roles=["admin"],
            groups=[],
            email="charlie@globex.com",
        )
        print(f"Charlie (Globex - Admin - Cross-Tenant Target):\n{token_charlie}")
        print("--------------------------------------------------------------------------------")


if __name__ == "__main__":
    asyncio.run(seed_data())
