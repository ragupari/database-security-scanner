from typing import Dict, Any, List, Optional
import re
import json

from agentTools.Tools import GetConfigFilesTool, GetVersionDetailsTool
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem
from classes.BaseClasses.BaseAgentScan import BaseAgentScan
from schemas.requests import CheckResult


#langchain
from langchain_community.tools import BaseTool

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

        TOOL USAGE SEQUENCE:
        1. First, use get_version_details to identify the database type and version
        2. Then, use get_config_files to examine the configuration files
        3. Analyze the real configuration data for security issues

        SECURITY CHECKS TO PERFORM:
        1. Check configuration files for weak authentication methods
        2. Verify password encryption settings
        3. Review connection security settings (SSL/TLS, encryption)
        4. Check for default or weak credentials
        5. Verify audit logging settings
        6. Check network security configurations
        7. Review file permission settings

        OUTPUT REQUIREMENTS:
        Provide a **structured JSON report** with the following format:

        {{
          "database_engine": "PostgreSQL/MySQL/etc",
          "version": "detected_version",
          "findings": [
            {{
              "config_file": "config_file_path",
              "setting": "specific_configuration_parameter",
              "issue": "clear_description_of_security_issue",
              "current_value": "current_setting_value",
              "recommended_value": "secure_setting_value",
              "severity": "critical|high|medium|low",
              "compliance_reference": "GDPR Art. 32|PCI DSS 2.2.4|NIST SP 800-53",
              "evidence": "specific_configuration_snippet_or_example"
            }}
          ],
          "overall_status": "PASS|FAIL",
          "summary": {{
            "critical_findings": 0,
            "high_findings": 0,
            "medium_findings": 0,
            "low_findings": 0,
            "total_findings": 0
          }}
        }}

        IMPORTANT JSON FORMATTING RULES:
        - Use double quotes for all keys and string values
        - Do NOT use single quotes for JSON strings
        - Do NOT escape single quotes within strings
        - Ensure all brackets and braces are properly closed
        - Remove any trailing commas

        EXAMPLE of proper evidence format:
        "evidence": "listen_addresses = 'localhost'"

        Be thorough, factual, and provide actionable recommendations with specific evidence.
        Always include the database engine and version in your analysis.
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
        """Parse structured JSON output for configuration security audit"""
        try:
            output_text = self._extract_output_from_agent_result(agent_result)
            output_lower = output_text.lower()

            # Try to parse JSON output
            parsed_json = None
            try:
                # Look for JSON pattern in the output
                match = re.search(r"\{.*\}", output_text, re.DOTALL)
                if match:
                    json_part = match.group(0)
                    parsed_json = json.loads(json_part)
            except Exception as e:
                print(f"JSON parsing failed: {e}")
                parsed_json = None

            # Determine overall status
            if parsed_json and "overall_status" in parsed_json:
                status = parsed_json["overall_status"].upper()
            elif parsed_json and "findings" in parsed_json:
                # If findings exist but no overall_status, check if findings array is empty
                status = "PASS" if len(parsed_json["findings"]) == 0 else "FAIL"
            elif any(word in output_lower for word in ["secure", "no issues", "compliant", "passed", "no vulnerabilities", "no findings"]):
                status = "PASS"
            else:
                status = "FAIL"

            # Determine severity based on findings
            severity = self._calculate_overall_severity(parsed_json, output_lower)

            return CheckResult(
                check_id=self.check_id,
                status=status,
                message="Configuration security scan completed by AI security auditor",
                evidence={"agent_result": parsed_json} if parsed_json else {"agent_result": output_text},
                article_refs=["Art. 32(1) Security of processing", "PCI DSS 2.2.4", "NIST SP 800-53"],
                severity=severity
            )
        except Exception as e:
            print("Exception in _parse_agent_result", e)
            # Fallback: return the raw result as evidence
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Scan completed but parsing failed: {str(e)}",
                evidence={"agent_result": str(agent_result)},
                severity="unknown"
            )

    def _calculate_overall_severity(self, parsed_json: Optional[Dict], output_lower: str) -> str:
        """Calculate overall severity based on findings"""
        if parsed_json and "findings" in parsed_json:
            severities = []
            for finding in parsed_json["findings"]:
                if "severity" in finding:
                    severities.append(finding["severity"].lower())
            
            if "critical" in severities:
                return "critical"
            elif "high" in severities:
                return "high"
            elif "medium" in severities:
                return "medium"
            elif "low" in severities:
                return "low"
            elif severities:  # If we have findings but no specific severity
                return "medium"
        
        # Fallback to text-based severity detection
        if any(word in output_lower for word in ["critical", "severe", "emergency"]):
            return "critical"
        elif any(word in output_lower for word in ["high", "urgent"]):
            return "high"
        elif any(word in output_lower for word in ["medium", "moderate"]):
            return "medium"
        elif any(word in output_lower for word in ["low", "minor"]):
            return "low"
        else:
            return "medium"  # Default to medium if unknown
        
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