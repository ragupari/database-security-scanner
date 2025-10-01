from classes.BaseClasses.DatabaseConfigChecker import DatabaseConfigChecker
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from classes.ConcreteDBMSs.MySQLDatabaseManagementSystem import MySQLDatabaseManagementSystem
from classes.ConcreteDBMSs.PostgresSQLDatabaseManagementSystem import PostgresSQLDatabaseManagementSystem
from classes.UserAuditCheckers.MySQLUserAuditChecker import MySQLUserAuditChecker
from classes.UserAuditCheckers.PostgresUserAuditChecker import PostgresUserAuditChecker


class UserAuditCheckerFactory():
    def get_user_audit_checker(self, dbms: DatabaseManagementSystem) -> DatabaseConfigChecker:
        dbmsUserAuditChecker = None
        if isinstance(dbms, PostgresSQLDatabaseManagementSystem):
            dbmsUserAuditChecker = PostgresUserAuditChecker()

        elif isinstance(dbms, MySQLDatabaseManagementSystem):
            dbmsUserAuditChecker = MySQLUserAuditChecker()

        else: 
            raise ValueError("dbms class not match any of given values in get_config_checker()")
        
        return dbmsUserAuditChecker
        