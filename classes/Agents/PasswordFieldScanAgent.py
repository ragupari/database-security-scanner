import re
from typing import Dict, Any, List, Optional

from agentTools.Tools import GetTablesTool, GetTableAttributesTool, SelectTableTool
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from classes.BaseClasses.BaseAgentScan import BaseAgentScan
from schemas.requests import CheckResult

#langchain
from langchain_community.tools import BaseTool

class PasswordFieldScanAgent(BaseAgentScan):
    """Agent for configuration file scanning with explicit tools"""
    
    def __init__(self):
        super().__init__("PASSWORD_FIELD_SCAN_AGENT")
    
    def _get_scan_prompt(self, context: Dict[str, Any], args: Optional[Dict[str, Any]]) -> str:        
        return f"""
        You are a **senior database security auditor** tasked with performing a **password field security assessment**.

        ### OBJECTIVE
        Analyze database schemas and sample data to identify:
        - Whether passwords are stored securely (hashed + salted)
        - The type of hashing algorithm used (e.g., bcrypt, SHA-256, MD5, etc.)
        - Any evidence of plaintext or weakly hashed passwords
        - Recommendations for remediation

        ### TOOLS AVAILABLE
        - `get_tables`: Retrieve all tables in the database.
        - `get_table_attributes`: Get column names and data types for a specific table.
        - `select_table_data`: Select a sample of data from a specific table for analysis.

        ### SECURITY CHECKS TO PERFORM
        1. Identify all tables that may store password-like fields (e.g., password, pass, secret, key).
        2. Inspect column data to detect hashing formats (bcrypt, SHA, MD5, etc.).
        3. Detect insecure storage (plaintext or reversible encryption).
        4. Recommend strong hashing algorithms (bcrypt, Argon2, PBKDF2).
        5. Verify use of salts and adequate iteration counts where applicable.

        ### OUTPUT REQUIREMENTS
        Provide a **structured report** with:
        - **Findings:** List of tables/columns with potential issues
        - **Evidence:** Sample hashes or plaintext examples
        - **Severity:** One of [Critical, High, Medium, Low]
        - **Recommendations:** Specific fixes
        - **Compliance References:** (GDPR, PCI DSS, NIST SP 800-63)

        ### OUTPUT FORMAT (JSON preferred)
        {{
          "findings": [
            {{
              "table": "users",
              "column": "password",
              "issue": "MD5 hash detected - weak hashing algorithm",
              "severity": "High",
              "recommendation": "Migrate to bcrypt or Argon2 with per-user salt",
              "evidence": "hash starts with '5f4dcc3b5aa765d61d8327deb882cf99'"
            }}
          ],
          "overall_status": "FAIL"
        }}

        Be thorough, factual, and concise. Only include confirmed findings.
        """
    
    def _get_tools(self, dbms: DatabaseManagementSystem, args: Optional[Dict[str, Any]]) -> List[BaseTool]:
        """Get all tools for this agent"""
        try:
            tools = [
                GetTablesTool(dbms=dbms),
                GetTableAttributesTool(dbms=dbms),
                SelectTableTool(dbms=dbms),
            ]
            
            return tools
        except Exception as e:
            print("Exception in _get_tools in PasswordFieldScanAgent", e)
            raise Exception(e)

    def _parse_agent_result(self, agent_result: Any) -> CheckResult:
        """Parse structured or unstructured agent output for password security audit."""
        try:
            output_text = self._extract_output_from_agent_result(agent_result)
            output_lower = output_text.lower()

            # Try to detect if output is JSON
            parsed_json = None
            try:
                import json
                match = re.search(r"\{.*\}", output_text, re.DOTALL)
                if match:
                    json_part = match.group(0)
                    parsed_json = json.loads(json_part)

            except Exception:
                print("json.loads(output_text) Exception")
                pass  # It might be free-form text, not JSON

            # Determine overall status
            if parsed_json and "overall_status" in parsed_json:
                status = parsed_json["overall_status"].upper()
            elif any(w in output_lower for w in ["no issue", "secure", "compliant", "hashed properly", "passed"]):
                status = "PASS"
            else:
                status = "FAIL"

            # Infer severity
            if parsed_json and parsed_json.get("findings"):
                severities = [f.get("severity", "").lower() for f in parsed_json["findings"]]
                if "critical" in severities:
                    severity = "critical"
                elif "high" in severities:
                    severity = "high"
                elif "medium" in severities:
                    severity = "medium"
                else:
                    severity = "low"
            else:
                if "critical" in output_lower:
                    severity = "critical"
                elif "high" in output_lower:
                    severity = "high"
                elif "medium" in output_lower:
                    severity = "medium"
                else:
                    severity = "low"

            return CheckResult(
                check_id=self.check_id,
                status=status,
                message="Agent based password field security audit completed successfully.",
                # evidence={"raw_output": output_text, "parsed": parsed_json} if parsed_json else {"raw_output": output_text},
                evidence={"agent_result" : parsed_json},
                article_refs=["GDPR Art. 32", "PCI DSS 3.4", "NIST SP 800-63B"],
                severity=severity
            )

        except Exception as e:
            print("Exception in _parse_agent_result", e)
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Failed to parse agent result: {str(e)}",
                evidence={"raw_agent_result": str(agent_result)},
                severity="unknown"
            )
        
    def _extract_output_from_agent_result(self, agent_result: Dict) -> str:
        """Extract final LLM output text regardless of agent result structure."""
        try:
            # Case 1: AgentExecutor dict with 'output'
            if isinstance(agent_result, dict):
                if "output" in agent_result:
                    return str(agent_result["output"])
                if "final_output" in agent_result:
                    return str(agent_result["final_output"])
                if "messages" in agent_result:
                    messages = agent_result["messages"]
                    for msg in reversed(messages):
                        if hasattr(msg, "content") and msg.content:
                            return str(msg.content)
                return str(agent_result)

            # Case 2: LangChain AgentFinish or AIMessage
            if hasattr(agent_result, "return_values"):
                return str(agent_result.return_values.get("output", ""))
            if hasattr(agent_result, "content"):
                return str(agent_result.content)

            # Case 3: Fallback to string
            return str(agent_result)

        except Exception as e:
            print("Error extracting output:", e)
            return str(agent_result)