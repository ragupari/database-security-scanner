import json
from pathlib import Path
import re
from typing import Any, Dict, List
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from schemas.types import PasswordFieldInfo
from utils.AI_adapter import get_ai_response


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

            path = Path("./resources/candidate_passwords.json")
            if not path.exists():
                return []
            data = None
            with open(path, "r") as f:
                data = json.load(f)

            if not data:
                raise Exception("Could not load ./resources/candidate_passwords.json")
            
            CANDIDATE_PASSWORD_FIELDS = data["candidates"]

            if not CANDIDATE_PASSWORD_FIELDS:
                raise Exception("CANDIDATE_PASSWORD_FIELDS is empty")
            
            tables_attributes = await dbms.get_tables_attributes()
            tablesWithPassword = []

            if not tables_attributes:
                return []
            
            for table in tables_attributes:
                attributes = tables_attributes.get(table)
                for attribute in attributes:
                    if attribute[0].lower() in CANDIDATE_PASSWORD_FIELDS:
                        tablesWithPassword.append(PasswordFieldInfo(table=table, password_column=attribute[0], confidence=0.9))
            return tablesWithPassword
        
        except Exception as e:
            print("Exception in BrutePasswordAttributeFindStrategy().get_password_attribute()", e)


class SemanticPasswordAttributeFindStrategy(PasswordAttributeFindStrategy):
    async def get_password_attribute(dbms : DatabaseManagementSystem) -> list[PasswordFieldInfo]:
        # check from histrical dictory - passwd, pass, password
        raise NotImplementedError


class AIPasswordAttributeFindStrategy(PasswordAttributeFindStrategy):
    async def get_password_attribute(dbms : DatabaseManagementSystem) -> list[PasswordFieldInfo]:
        """
        Ask an LLM to identify password/secret columns from table schema.
        Falls back to a simple name-based check if AI fails.
        """
        try:
            tables_attributes: Dict[str, List[Any]] = await dbms.get_tables_attributes()
            if not tables_attributes:
                return []

            # Build a short prompt (keep it minimal)
            lines = ["Return a JSON array of objects {\"table\":\"...\",\"column\":\"...\",\"confidence\":0-1}.",
                    "Only return JSON. Schema:"]

            for tbl, cols in tables_attributes.items():
                col_names = [ (c[0] if isinstance(c,(list,tuple)) else (c.get("name") if isinstance(c,dict) else str(c)))
                            for c in cols ]
                lines.append(f"- {tbl}: {', '.join(col_names)}")

            lines.append("")
            lines.append("You are an expert database security analyst. ")
            lines.append("Your task is to review the provided database schema and ONLY identify columns that are intended to store a user's *login password* or *password hash*.")
            lines.append("Rules:")
            lines.append("- Strictly **exclude** columns that store other types of sensitive data")
            lines.append("- Do NOT mark payment card fields (names like card, card_number, credit_card, card_expiry, card_cvv)")
            lines.append("- Do NOT mark columns like id, email, name, created_at, amount, item, user_id, timestamps, etc.")
            lines.append("- Only return columns that are *clearly password-related or secret-related*.")
            lines.append("- If the column name is ambiguous, DO NOT return them")
            lines.append("- Columns likely containing passwords or secrets often include names like password, pwd, pass, secret, token, key, hash. Mark confidence high for exact matches.")
            prompt = "\n".join(lines)

            # Call AI (gemini wrapper you provided)
            ai_text = await get_ai_response(provider="gemini", prompt=prompt)
            print("AI response", ai_text)
            tablesWithPassword = []

            match = re.search(r"\[.*\]", ai_text, re.DOTALL)
            if match:
                json_part = match.group(0)

            try:
                parsed = json.loads(json_part)
                if isinstance(parsed, list):
                    for item in parsed:
                        table = item.get("table")
                        column = item.get("column")
                        confidence = item.get("confidence", 0.0)
                        if table and column and confidence > 0.5:
                            tablesWithPassword.append(
                                PasswordFieldInfo(
                                    table=table,
                                    password_column=column,
                                    confidence=confidence,
                                )
                            )
            except json.JSONDecodeError:
                print("AI returned invalid JSON, skipping parse fallback")

            return tablesWithPassword

        except Exception as e:
            # on error, return empty list (or you can re-run fallback or log)
            print("AI password detection failed:", e)
            return []
