from typing import Optional
from classes.BaseClasses.DatabaseConfigChecker import DatabaseConfigChecker
from classes.ConcreteDBMSs.MySQLDatabaseManagementSystem import MySQLDatabaseManagementSystem

class MySQLConfigChecker(DatabaseConfigChecker):
    def __init__(self, dbms: MySQLDatabaseManagementSystem):
        self.dbms = dbms

    def check_config(self, provided_paths: Optional[list[str]] = None ) -> dict[str, bool]:
        raise NotImplementedError
