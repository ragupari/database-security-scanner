
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from classes.BaseClasses.DatabasePasswordFieldChecker import DatabasePasswordFieldChecker
from classes.Strategies.PasswordAttributeFindStrategy import AIPasswordAttributeFindStrategy, BrutePasswordAttributeFindStrategy
from classes.Strategies.PasswordCheckStrategy import AIPasswordCheckStrategy, BrutePasswordCheckStrategy


class DatabasePasswordFieldCheckerFactory:
    @staticmethod
    def getPasswordFieledChecker(dbms: DatabaseManagementSystem, passwordFieldFinder: str, passwordChecker: str):
        dbms_checker = None

        # Decide which password field finder strategy to use
        if passwordFieldFinder.lower() == "ai":
            findPasswordField = AIPasswordAttributeFindStrategy
        elif passwordFieldFinder.lower() == "brute":
            findPasswordField = BrutePasswordAttributeFindStrategy
        else:
            raise ValueError(f"Unknown passwordFieldFinder: {passwordFieldFinder}")

        # Decide which password checking strategy to use
        if passwordChecker.lower() == "brute":
            passwordCheck = BrutePasswordCheckStrategy
        elif passwordChecker.lower() == "ai":
            raise NotImplementedError("AIPasswordCheckStrategy not implemented")
            # passwordCheck = AIPasswordCheckStrategy
        else:
            raise ValueError(f"Unknown passwordChecker: {passwordChecker}")
        
        # Create and return the composite checker
        dbms_checker = DatabasePasswordFieldChecker(
            dbms=dbms,
            findPasswordField=findPasswordField,
            passwordCheck=passwordCheck,
        )
        return dbms_checker
