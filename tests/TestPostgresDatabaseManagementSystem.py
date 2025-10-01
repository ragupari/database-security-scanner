import asyncio
from classes.ConcreteDBMSs.PostgresSQLDatabaseManagementSystem import PostgresSQLDatabaseManagementSystem

async def test_fetch_tables():
    db = PostgresSQLDatabaseManagementSystem()

    # Replace with your test DB credentials
    await db.connect_with_password(
        user="tester",
        password="testerpw",
        host="localhost",
        port="5432",
        database="testdb"
    )

    await db.fetch_tables()
    print("Tables:", db.tables)

    await db.close_connection()

if __name__ == "__main__":
    asyncio.run(test_fetch_tables())
