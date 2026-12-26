import asyncio
from sqlalchemy import select
from src.database import AsyncSessionLocal
from src.models.compliance import ComplianceModule, Checklist

async def main():
    async with AsyncSessionLocal() as session:
        r_mods = await session.execute(select(ComplianceModule))
        mods = list(r_mods.scalars().all())
        print("=== COMPLIANCE MODULES IN DATABASE ===")
        for m in mods:
            print(f"- {m.id}: {m.name} ({m.scanner_engine})")

        r_chks = await session.execute(select(Checklist.agent_name).distinct())
        agent_names = list(r_chks.scalars().all())
        print("\n=== DISTINCT AGENT NAMES IN CHECKLISTS ===")
        for a in agent_names:
            print(f"- {a}")

if __name__ == "__main__":
    asyncio.run(main())

