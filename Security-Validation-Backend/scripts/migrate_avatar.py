import asyncio
from sqlalchemy import text
from src.database import engine, AsyncSessionLocal
from src.services.iam_service import IAMService, MALE_AVATAR_URL

async def main():
    print("Checking database connection and applying avatar migration...")
    try:
        async with engine.begin() as conn:
            # Check or add avatar_url column to users table
            try:
                await conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url VARCHAR;"))
                print("Column avatar_url ensured on users table.")
            except Exception as e:
                print(f"Notice on ALTER TABLE: {e}")

            # Update existing lwcg2390 or Sunil Saini record directly in DB
            try:
                res = await conn.execute(
                    text(
                        "UPDATE users SET avatar_url = :avatar "
                        "WHERE LOWER(username) = 'lwcg2390' OR LOWER(name) LIKE '%sunil%';"
                    ),
                    {"avatar": MALE_AVATAR_URL}
                )
                print(f"Updated {res.rowcount} user records matching lwcg2390/Sunil.")
            except Exception as e:
                print(f"Notice on UPDATE users: {e}")

        # Also run seed_initial_users to make sure user exists
        async with AsyncSessionLocal() as session:
            seeded = await IAMService.seed_initial_users(session)
            print(f"seed_initial_users executed: {seeded} users synchronized.")

        print("Migration and avatar sync completed successfully.")
    except Exception as ex:
        print(f"Database update encountered: {ex}")

if __name__ == "__main__":
    asyncio.run(main())

