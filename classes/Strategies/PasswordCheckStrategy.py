# Interfaces
import inspect
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from schemas.types import NotSecurePasswordField, PasswordFieldInfo
from utils.hash_detector import detect_hash


class IHashedPasswordCheckStrategy:
    async def isHashed(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecurePasswordField]:
        raise NotImplementedError
    
class ISaltedPasswordCheckStrategy:
    async def isSalted(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> bool:
        raise NotImplementedError

# 
class PasswordCheckStrategy(IHashedPasswordCheckStrategy, ISaltedPasswordCheckStrategy):
    async def isHashed(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecurePasswordField]:
        raise NotImplementedError

    async def isSalted(password) -> bool:
        # Check if password has salt value stored with it.
        pass


# Concrete class
class BrutePasswordCheckStrategy(PasswordCheckStrategy):
    async def isHashed(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecurePasswordField]:
        try:
            if len(passwordFieldInfo) == 0:
                return []
            notSecure : list[NotSecurePasswordField] = []
            i = 0
            for info in passwordFieldInfo:
                data = await dbms.select_table(tableName=info.table, limit=5)
                if len(data) > 0:
                    password = str(data[0].get(info.password_column))
                    if password != None and len(password) > 0:
                        reslut = detect_hash(password)
                        if reslut.type == "unknown":
                            notSecure.append(NotSecurePasswordField(table=info.table, password_column=info.password_column, confidence=info.confidence, detection_result=reslut))
            return notSecure
        except Exception as e:
            current_func = inspect.currentframe().f_code.co_name
            trace = inspect.trace()
            print(f"Error occured in {current_func}", e, trace, sep="\n")

    async def isSalted(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecurePasswordField]:
        return False


class RegexPasswordCheckStrategy(PasswordCheckStrategy):
    async def isHashed(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecurePasswordField]:
        # Check if password matches known hash regex (bcrypt, sha256, etc.)
        # what if you want to sample some data and check length of them
        pass

    async def isSalted(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecurePasswordField]:
        # Check if password has salt value stored with it.
        pass


class AIPasswordCheckStrategy(PasswordCheckStrategy):
    async def isHashed(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecurePasswordField]:
        # Check if password matches known hash regex (bcrypt, sha256, etc.)
        # what if you want to sample some data and check length of them
        pass

    async def isSalted(dbms : DatabaseManagementSystem, passwordFieldInfo : list[PasswordFieldInfo]) -> list[NotSecurePasswordField]:
        # Check if password has salt value stored with it.
        pass
