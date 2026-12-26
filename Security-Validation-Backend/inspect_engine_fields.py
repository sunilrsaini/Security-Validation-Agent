import asyncio
from src.database import AsyncSessionLocal
from src.models.compliance import SecurityEngineConfig
from sqlalchemy.future import select

async def run():
    async with AsyncSessionLocal() as s:
        res = await s.execute(select(SecurityEngineConfig).where(SecurityEngineConfig.id == 'sast'))
        r = res.scalars().first()
        if r:
            print('FIELDS:', {c.name: getattr(r, c.name) for c in r.__table__.columns if c.name not in ('system_prompt', 'user_prompt')})

if __name__ == '__main__':
    asyncio.run(run())
