from classes.Strategies.password_check_strategy import PasswordCheckStrategy
from classes.Strategies.password_attribute_find_strategy import PasswordAttributeFindStrategy
from classes.BaseClasses.database_management_system import DatabaseManagementSystem
from schemas.types import PasswordFieldInfo

class DatabaseChecker():
    def __init__(self, dbms: DatabaseManagementSystem, findPasswordField: PasswordAttributeFindStrategy, passwordCheck : PasswordCheckStrategy):
        self.dbms : DatabaseManagementSystem = dbms
        self.findPasswordField : PasswordAttributeFindStrategy | None = findPasswordField
        self.passwordCheck : PasswordCheckStrategy | None = passwordCheck

        self.passwordFieldInfo : list[PasswordFieldInfo] = [] 

    async def get_password_field(self):
        self.passwordFieldInfo = await self.findPasswordField.get_password_attribute(dbms=self.dbms)
        return self.passwordFieldInfo

    async def is_password_hashed(self):
        return await self.passwordCheck.isHashed(dbms=self.dbms, passwordFieldInfo=self.passwordFieldInfo)


    def check_logs_enabled(self, tablename):
        # check audit compliance
        raise NotImplementedError