from classes.Strategies.PasswordCheckStrategy import PasswordCheckStrategy
from classes.Strategies.PasswordAttributeFindStrategy import PasswordAttributeFindStrategy
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from schemas.types import PasswordFieldInfo

class DatabasePasswordFieldChecker():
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

    async def is_password_salted(self):
        return await self.passwordCheck.isSalted(dbms=self.dbms, passwordFieldInfo=self.passwordFieldInfo)