import unittest
import asyncio

from classes.Factory.UserAuditCheckerFactory import UserAuditCheckerFactory
from classes.ConcreteDBMSs.PostgresSQLDatabaseManagementSystem import PostgresSQLDatabaseManagementSystem
from schemas.requests import ConnectionIn
class TestPostgresSQLDatabaseManagementSystem(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # Set up a sample connection object (replace with your test DB credentials)
        cls.conn_info = ConnectionIn(
            user="vulnuser",
            password="12345",
            host="localhost",
            port=5433,
            database="vuln_db"
        )
        cls.dbms = PostgresSQLDatabaseManagementSystem()

    def test_connect_and_close(self):
        async def run_test():
            # Connect
            await self.dbms.connect_with_password(**self.conn_info.__dict__)
            self.assertIsNotNone(self.dbms.connection)

            # Close
            await self.dbms.close_connection()
            self.assertIsNone(self.dbms.connection)

        asyncio.run(run_test())

    def test_postgres_user_audit(self):
        async def run_test():
            # Connect
            await self.dbms.connect_with_password(**self.conn_info.__dict__)
            self.assertIsNotNone(self.dbms.connection)

            collected_data = await self.dbms.get_user_permissions()

            # Add artificial abnormal grants
            collected_data["table_grants"].append({
                "grantee": "PUBLIC",
                "table_schema": "pg_catalog",
                "table_name": "pg_type",
                "privilege_type": "ABNORMAL",
                "is_grantable": "NO"
            })
            collected_data["column_grants"].append({
                "grantee": "PUBLIC",
                "table_schema": "pg_catalog",
                "table_name": "pg_type",
                "column_name": "col",
                "privilege_type": "ABNORMAL",
                "is_grantable": "NO"
            })
            collected_data["routine_grants"].append({
                "grantee": "PUBLIC",
                "routine_schema": "pg_catalog",
                "routine_name": "pg_type",
                "privilege_type": "ABNORMAL",
                "is_grantable": "NO"
            })
            collected_data["usage_grants"].append({
                "grantee": "PUBLIC",
                "object_schema": "pg_catalog",
                "object_name": "pg_type",
                "object_type": "object_type",
                "privilege_type": "ABNORMAL",
                "is_grantable": "NO"
            })
            collected_data["udt_grants"].append({
                "grantee": "PUBLIC",
                "udt_schema": "pg_catalog",
                "udt_name": "pg_type",
                "privilege_type": "ABNORMAL",
                "is_grantable": "NO"
            })
            collected_data["roles"].append({
                "rolname": "Abnormal",
                "rolsuper": "Abnormal",
                "rolcreaterole": "Abnormal",
                "rolcreatedb": "Abnormal",
                "rolcanlogin": "Abnormal",
                "rolreplication": "Abnormal",
                "rolbypassrls": "Abnormal",
                "rolvaliduntil": "Abnormal"
            })
            collected_data["role_memberships"].append({
                "role_name": "PUBLIC",
                "member_name": "pg_catalog",
                "grantor_name": "pg_type",
                "admin_option": "ABNORMAL",
            })

            admin_users = ['vulnuser']

            checker = UserAuditCheckerFactory().get_user_audit_checker(dbms=self.dbms)

            results = checker.analyze_role_table_grants(collector_results=collected_data, admin_users=admin_users)
            
            self.assertIsInstance(results, dict)
            self.assertIn("findings", results)
            print(results)

            findings = [f for f in results["findings"]]

            # Assert all expected abnormal findings were caught
            expected_findings = [
                {'type': 'public_table_grant', 'severity': 'high', 'object': 'pg_catalog.pg_type', 'detail': 'PUBLIC has abnormal ABNORMAL on pg_catalog.pg_type'},
                {'type': 'public_column_grant', 'severity': 'high', 'object': {'table': 'pg_catalog.pg_type', 'column': 'col'}, 'detail': 'PUBLIC has column-level privilege'}, 
                {'type': 'routine_execute', 'severity': 'high', 'object': {'grantee': 'PUBLIC', 'routine': 'pg_catalog.pg_type'}, 'detail': 'Abnormal ABNORMAL privilege to pg_catalog.pg_type routine'}, 
                {'type': 'public_usage', 'severity': 'medium', 'object': {'object': 'pg_catalog.pg_type', 'type': 'object_type'}, 'detail': 'PUBLIC has PUBLIC on object_type pg_catalog.pg_type'}, 
                {'type': 'public_udt', 'severity': 'medium', 'object': 'pg_catalog.pg_type', 'detail': 'PUBLIC has abnormal UDT ABNORMAL on pg_catalog.pg_type'}
            ]

            for expected in expected_findings:
                self.assertIn(expected, findings, f"Expected finding '{expected}' not detected")
        
            # Optionally assert summary counts
            summary = results.get("summary", {})
            self.assertGreater(summary.get("total_findings", 0), 0)

            # Close
            await self.dbms.close_connection()
            self.assertIsNone(self.dbms.connection)

        asyncio.run(run_test())


if __name__ == "__main__":
    unittest.main()
