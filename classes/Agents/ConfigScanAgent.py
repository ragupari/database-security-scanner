from typing import Dict, Any, List, Optional

from agentTools.Tools import GetConfigFilesTool, GetVersionDetailsTool
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from classes.BaseClasses.BaseAgentScan import BaseAgentScan
from schemas.requests import CheckResult


#langchain
from langchain.tools import BaseTool

class ConfigScanAgent(BaseAgentScan):
    """Agent for configuration file scanning with explicit tools"""
    
    def __init__(self):
        super().__init__("CONFIG_FILES_SCAN_AGENT")
    
    def _get_scan_prompt(self, context: Dict[str, Any], args: Optional[Dict[str, Any]]) -> str:        
        return f"""
        You are a senior database security auditor conducting a database configuration security scan.

        MISSION:
        Perform a comprehensive security assessment of the database configuration.

        AVAILABLE TOOLS:
        - get_version_details: Check database version for known misconfigurations
        - get_config_files: Examine database configuration files.

        SECURITY CHECKS TO PERFORM:
            - Check configuration files for weak authentication methods
            - Verify password encryption settings
            - Review connection security settings

        FOCUS AREA: comprehensive configuration scan

        OUTPUT REQUIREMENTS:
        - Identify database engine (PostgreSQL, MySQL, etc) you can use `get_version_details` tool
        - List each security finding with specific evidence
        - Rate severity (critical, high, medium, low)
        - Provide concrete remediation steps
        - Reference compliance standards (GDPR, PCI DSS, NIST)
        - Include configuration snippets as evidence

        Conduct a thorough analysis and provide actionable security recommendations.
        """
    
    def _get_tools(self, dbms: DatabaseManagementSystem, args: Optional[Dict[str, Any]]) -> List[BaseTool]:
        """Get all tools for this agent"""
        remote_args = args.get("remote", {}) if args else {}
        config_paths = args.get("config_paths", []) if args else []
        try:
            tools = [
                GetVersionDetailsTool(dbms=dbms),
                GetConfigFilesTool(dbms=dbms, remote_args=remote_args, config_paths=config_paths),
            ]
            
            return tools
        except Exception as e:
            print("Exception in _get_tools", e)
            raise Exception(e)

    def _parse_agent_result(self, agent_result: Any) -> CheckResult:
        """Enhanced parsing for config scan results - handles both dict and string results"""
        try:
            # Extract the actual output text from the agent result
            if isinstance(agent_result, dict):
                # New format: extract from the last AIMessage
                output_text = self._extract_output_from_agent_result(agent_result)
            else:
                # Old format: assume it's already a string
                output_text = str(agent_result)
            
            # Convert to lowercase for case-insensitive matching
            output_lower = output_text.lower()
            
            # Simple heuristic for status and severity
            if any(word in output_lower for word in ["secure", "no issues", "compliant", "passed", "no vulnerabilities", "no findings"]):
                status = "PASS"
                severity = "N/A"
            else:
                status = "FAIL"
                if any(word in output_lower for word in ["critical", "severe", "emergency"]):
                    severity = "critical"
                elif any(word in output_lower for word in ["high", "urgent"]):
                    severity = "high" 
                elif any(word in output_lower for word in ["medium", "moderate"]):
                    severity = "medium"
                else:
                    severity = "low"

            return CheckResult(
                check_id=self.check_id,
                status=status,
                message="Configuration security scan completed by AI security auditor",
                evidence={"security_analysis": output_text},
                article_refs=["Art. 32(1) Security of processing"],
                severity=severity
            )
        except Exception as e:
            print("Exception in _parse_agent_result", e)
            # Fallback: return the raw result as evidence
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Scan completed but parsing failed: {str(e)}",
                evidence={"raw_agent_result": str(agent_result)},
                severity="unknown"
            )
        
    def _extract_output_from_agent_result(self, agent_result: Dict) -> str:
        """Extract the final output text from agent execution result"""
        
        # Method 1: Try to get from the output key
        if "output" in agent_result:
            return str(agent_result["output"])
        
        # Method 2: Extract from messages list (your current format)
        if "messages" in agent_result:
            messages = agent_result["messages"]
            # Find the last AIMessage that has content (not tool calls)
            for msg in reversed(messages):
                if hasattr(msg, 'content') and msg.content and not hasattr(msg, 'tool_calls'):
                    return str(msg.content)
                elif hasattr(msg, 'content') and msg.content:
                    return str(msg.content)
        
        # Method 3: Fallback to string representation
        return str(agent_result)