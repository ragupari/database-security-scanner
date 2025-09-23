from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from schemas.types import PasswordFieldInfo


class PasswordAttributeFindStrategy:
    async def get_password_attribute(dbms : DatabaseManagementSystem) -> list[PasswordFieldInfo]:
        raise NotImplementedError


class BrutePasswordAttributeFindStrategy(PasswordAttributeFindStrategy):
    async def get_password_attribute(dbms : DatabaseManagementSystem) -> list[PasswordFieldInfo]:
        try:
            # common variations of password field names
            CANDIDATE_PASSWORD_FIELDS = [
                "password",
                "passwd",
                "pwd",
                "user_pass",
                "passcode",
                "secret",
                "hash",
                "pass_hash",
                "credential"
            ]

            tables_attributes = await dbms.get_tables_attributes()
            tablesWithPassword = []
            if tables_attributes and len(tables_attributes) >0:
                for table in tables_attributes:
                    attributes = tables_attributes.get(table)
                    for attribute in attributes:
                        if attribute[0].lower() in CANDIDATE_PASSWORD_FIELDS:
                            tablesWithPassword.append(PasswordFieldInfo(table=table, password_column=attribute[0]))
                return tablesWithPassword
            else:
                return []
        
        except Exception as e:
            print("error", e)


class SemanticPasswordAttributeFindStrategy(PasswordAttributeFindStrategy):
    async def get_password_attribute(dbms : DatabaseManagementSystem) -> list[PasswordFieldInfo]:
        # check from histrical dictory - passwd, pass, password
        raise NotImplementedError


class AIPasswordAttributeFindStrategy(PasswordAttributeFindStrategy):
    async def get_password_attribute(dbms : DatabaseManagementSystem) -> list[PasswordFieldInfo]:
        # get AI help to find
        raise NotImplementedError
