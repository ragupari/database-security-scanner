from classes.BaseClasses.DatabaseConfigChecker import DatabaseConfigChecker
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from classes.ConcreteDBMSs.MySQLDatabaseManagementSystem import MySQLDatabaseManagementSystem
from classes.ConcreteDBMSs.PostgresSQLDatabaseManagementSystem import PostgresSQLDatabaseManagementSystem
from classes.ConfigCheckers.MySQLConfigChecker import MySQLConfigChecker
from classes.ConfigCheckers.PostgresConfigChecker import PostgresConfigChecker


class ConfigCheckerFactory():
    def get_config_checker(self, dbms: DatabaseManagementSystem) -> DatabaseConfigChecker:
        dbmsConfigChecker = None
        if isinstance(dbms, PostgresSQLDatabaseManagementSystem):
            dbmsConfigChecker = PostgresConfigChecker(dbms=dbms)

        elif isinstance(dbms, MySQLDatabaseManagementSystem):
            dbmsConfigChecker = MySQLConfigChecker(dbms=dbms)

        else: 
            raise ValueError("dbms class not match any of given values in get_config_checker()")
        
        return dbmsConfigChecker
        