from typing import Dict, Any, List, Optional
from abc import ABC, abstractmethod

# Langchain imports
from langchain.agents import create_agent
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_community.tools import BaseTool

import config
from schemas.requests import CheckResult
from classes.BaseClasses.DatabaseManagementSystem import DatabaseManagementSystem

class BaseAgentScan(ABC):
    """Base class for all scan agents with explicit tools"""
    
    def __init__(self, check_id: str):
        self.check_id = check_id
    
    async def run_agent_scan(self, dbms: DatabaseManagementSystem, context: Dict[str, Any], args: Optional[Dict[str, Any]]) -> CheckResult:
        """Run agent-based scan with explicit tools"""
        try:
            print("Starting :", self.check_id)
            # Get tools for this scan
            tools = self._get_tools(dbms, args)
            
            # Initialize LLM
            llm = self._initialize_llm(args)
            
            # Create agent
            agent = create_agent(
                tools=tools,
                model=llm,
                # agent=AgentType.STRUCTURED_CHAT_ZERO_SHOT_REACT_DESCRIPTION,
                # verbose=True,
                # handle_parsing_errors=True,
                # max_iterations=8
            )
            
            # Get scan-specific prompt
            prompt = self._get_scan_prompt(context, args)
            
            # Execute agent
            agent_result = await agent.ainvoke({
                "messages": [{"role": "user", "content": prompt}]
            })
            
            self.print_agent_result_neatly(agent_result)

            # Parse result
            return self._parse_agent_result(agent_result)
            
        except Exception as e:
            print(e)
            return CheckResult(
                check_id=self.check_id,
                status="ERROR",
                message=f"Agent scan failed: {str(e)}",
                severity="unknown"
            )
    
    def _initialize_llm(self, args: Optional[Dict[str, Any]] = None):
        """Initialize the Gemini language model"""        
        return ChatGoogleGenerativeAI(
            model="gemini-2.0-flash",
            google_api_key=config.GEMINI_API_KEY,
            temperature=0,
            model_kwargs={
                "system_instruction": "You are a security audit assistant. Provide precise and safe recommendations."
            }
        )
    
    @abstractmethod
    def _get_tools(self, dbms: DatabaseManagementSystem, args: Optional[Dict[str, Any]]) -> List[BaseTool]:
        """Add nessasary tools required for the agent"""
        pass

    
    @abstractmethod
    def _get_scan_prompt(self, context: Dict[str, Any], args: Optional[Dict[str, Any]]) -> str:
        """Return the scan-specific prompt"""
        pass
    
    @abstractmethod
    def _parse_agent_result(self, agent_result: str) -> CheckResult:
        """Parse agent result into CheckResult"""
        # Basic parsing - override in subclasses for specific parsing
        pass

    def print_agent_result_neatly(self, agent_result: Dict) -> None:
        """Print agent execution results in a clean, readable format"""
        
        if not isinstance(agent_result, dict) or 'messages' not in agent_result:
            print("Invalid agent result format")
            return
        
        messages = agent_result['messages']
        total_input_tokens = 0
        total_output_tokens = 0
        total_tokens = 0
        
        print("=" * 80)
        print("AGENT EXECUTION RESULTS")
        print("=" * 80)
        
        for i, message in enumerate(messages):
            print(f"\n{'='*40} Message {i+1} {'='*40}")
            
            # Message type
            message_type = type(message).__name__
            print(f"Type: {message_type}")
            
            # Content
            if hasattr(message, 'content') and message.content:
                content = message.content
                # Truncate very long content for readability
                if len(content) > 500:
                    content_preview = content[:500] + "... [truncated]"
                    print(f"Content Preview:\n{content_preview}")
                else:
                    print(f"Content:\n{content}")
            
            # Tool calls (for AIMessages)
            if hasattr(message, 'tool_calls') and message.tool_calls:
                print(f"\nTool Calls:")
                for j, tool_call in enumerate(message.tool_calls):
                    print(f"  {j+1}. {tool_call.get('name', 'Unknown')}")
                    if 'args' in tool_call:
                        print(f"     Args: {tool_call['args']}")
            
            # Tool responses (for ToolMessages)
            if hasattr(message, 'name') and hasattr(message, 'content'):
                print(f"Tool: {message.name}")
                tool_content = message.content
                print(f"Tool Response:\n{tool_content}")

            
            # Token usage
            usage = getattr(message, 'usage_metadata', {})
            if usage:
                input_tokens = usage.get('input_tokens', 0)
                output_tokens = usage.get('output_tokens', 0)
                msg_total_tokens = usage.get('total_tokens', 0)
                
                total_input_tokens += input_tokens
                total_output_tokens += output_tokens
                total_tokens += msg_total_tokens
                
                print(f"\nToken Usage:")
                print(f"  Input: {input_tokens}")
                print(f"  Output: {output_tokens}")
                print(f"  Total: {msg_total_tokens}")
                
                # Show cache info if available
                input_details = usage.get('input_token_details', {})
                if input_details.get('cache_read', 0) > 0:
                    print(f"  Cache Read: {input_details['cache_read']}")
            
            # Response metadata
            response_meta = getattr(message, 'response_metadata', {})
            if response_meta:
                finish_reason = response_meta.get('finish_reason', 'N/A')
                model_name = response_meta.get('model_name', 'N/A')
                print(f"Model: {model_name}, Finish Reason: {finish_reason}")
        
        # Summary
        print("\n" + "=" * 80)
        print("TOKEN USAGE SUMMARY")
        print("=" * 80)
        print(f"Total Input Tokens:  {total_input_tokens}")
        print(f"Total Output Tokens: {total_output_tokens}")
        print(f"Total Tokens:        {total_tokens}")
        print(f"Estimated Cost:      ${total_tokens * 0.0000005:.6f}")  # Approximate cost
        
        # Extract and print final analysis
        final_message = self._extract_final_analysis(messages)
        if final_message:
            print("\n" + "=" * 80)
            print("FINAL ANALYSIS")
            print("=" * 80)
            print(final_message)

    def _extract_final_analysis(self, messages: List) -> str:
        """Extract the final analysis from the agent messages"""
        # Look for the last AIMessage that has substantial content
        for message in reversed(messages):
            if (hasattr(message, 'content') and message.content and 
                hasattr(message, 'tool_calls') and not message.tool_calls):
                # This is likely the final analysis (no tool calls)
                return message.content
        return "No final analysis found"