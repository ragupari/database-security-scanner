import unittest
import asyncio

from classes.ConcreteDBMSs.MySQLDatabaseManagementSystem import MySQLDatabaseManagementSystem
from schemas.requests import ConnectionIn

class TestMySQLDatabaseManagementSystem(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # Set up a sample connection object (replace with your test DB credentials)
        cls.conn_info = ConnectionIn(
            user="testuser",
            password="testpass",
            host="localhost",
            port=3306,
            database="testdb"
        )
        cls.dbms = MySQLDatabaseManagementSystem()

    def test_connect_and_close(self):
        async def run_test():
            # Connect
            await self.dbms.connect_with_password(**self.conn_info.__dict__)
            self.assertIsNotNone(self.dbms.connection)

            # Close
            await self.dbms.close_connection()
            self.assertIsNone(self.dbms.connection)

        asyncio.run(run_test())

    def test_fetch_tables_and_attributes(self):
        async def run_test():
            await self.dbms.connect_with_password(**self.conn_info.__dict__)

            tables = await self.dbms.get_tables()
            self.assertIsInstance(tables, list)

            for table in tables:
                attrs = await self.dbms.get_table_attributes(table)
                self.assertIsInstance(attrs, list)
                for col in attrs:
                    self.assertIsInstance(col, tuple)
                    self.assertEqual(len(col), 2)
            print("get_tables:\n",tables)
            await self.dbms.close_connection()

        asyncio.run(run_test())

    def test_select_table(self):
        async def run_test():
            await self.dbms.connect_with_password(**self.conn_info.__dict__)

            tables = await self.dbms.get_tables()
            if tables:
                data = await self.dbms.select_table(tables[0], limit=1)
                print("select_table:\n", data)
                self.assertIsInstance(data, list)
                if data:
                    self.assertIsInstance(data[0], dict)

            await self.dbms.close_connection()
    
        asyncio.run(run_test())


if __name__ == "__main__":
    unittest.main()
