"""
Tool Manager - Abstraction layer for security tools.

Hermes never executes tools directly. Hermes communicates with Tool Manager.
Tool Manager handles all external tool execution.

This provides:
- Clean separation between Hermes (AI) and tools
- Consistent interface for all tools
- Async execution
- Result standardization
- Error handling
- Rate limiting
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Type
from uuid import UUID, uuid4


class ToolType(str, Enum):
    """Types of security tools."""
    BROWSER = "browser"  # Playwright
    NETWORK = "network"  # nmap
    HTTP = "http"  # curl
    DNS = "dns"  # dig
    TLS = "tls"  # openssl
    DISCOVERY = "discovery"  # ffuf
    TEMPLATES = "templates"  # nuclei
    CLOUD = "cloud"  # AWS CLI


class ToolStatus(str, Enum):
    """Status of tool execution."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    SKIPPED = "skipped"


@dataclass
class ToolRequest:
    """Request to execute a tool."""
    tool_type: ToolType
    command: str
    target: str
    timeout: int = 300  # 5 minutes
    parameters: Dict[str, Any] = None
    assessment_id: Optional[UUID] = None
    
    def __post_init__(self):
        if self.parameters is None:
            self.parameters = {}


@dataclass
class ToolResult:
    """Result from tool execution."""
    tool_type: ToolType
    command: str
    raw_output: str
    exit_code: int
    execution_time_ms: int
    timestamp: datetime
    parsed_data: Dict[str, Any]
    errors: List[str]
    warnings: List[str]
    
    def __init__(
        self,
        tool_type: ToolType,
        command: str,
        raw_output: str,
        exit_code: int = 0,
        execution_time_ms: int = 0,
        parsed_data: Optional[Dict[str, Any]] = None,
        errors: Optional[List[str]] = None,
        warnings: Optional[List[str]] = None,
    ):
        self.tool_type = tool_type
        self.command = command
        self.raw_output = raw_output
        self.exit_code = exit_code
        self.execution_time_ms = execution_time_ms
        self.timestamp = datetime.utcnow()
        self.parsed_data = parsed_data or {}
        self.errors = errors or []
        self.warnings = warnings or []
    
    @property
    def success(self) -> bool:
        return self.exit_code == 0 and not self.errors


class BaseTool(ABC):
    """
    Abstract base class for all security tools.
    
    Every tool must implement this interface.
    Hermes only knows about this interface, not implementation details.
    """
    
    tool_type: ToolType
    name: str
    description: str
    requires_confirmation: bool = False
    max_timeout: int = 300
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.id = uuid4()
    
    @abstractmethod
    async def validate_target(self, target: str) -> bool:
        """
        Validate if target is suitable for this tool.
        
        Args:
            target: URL, IP, or hostname
            
        Returns:
            True if tool can be run against target
        """
        pass
    
    @abstractmethod
    async def build_command(self, request: ToolRequest) -> str:
        """
        Build the command to execute.
        
        Args:
            request: Tool request with parameters
            
        Returns:
            Command string to execute
        """
        pass
    
    @abstractmethod
    async def parse_output(self, raw_output: str, exit_code: int) -> Dict[str, Any]:
        """
        Parse raw tool output into structured data.
        
        Args:
            raw_output: Tool stdout/stderr
            exit_code: Tool exit code
            
        Returns:
            Structured data dictionary
        """
        pass
    
    @abstractmethod
    async def execute(self, request: ToolRequest) -> ToolResult:
        """
        Execute the tool and return result.
        
        This is the main entry point. Tool implementations
        should NOT implement this directly - use _do_execute.
        
        Args:
            request: Tool request
            
        Returns:
            ToolResult with execution details
        """
        pass
    
    async def check_prerequisites(self) -> bool:
        """
        Check if tool prerequisites are met.
        
        Returns:
            True if tool can be executed
        """
        return True
    
    def get_metadata(self) -> Dict[str, Any]:
        """Get tool metadata for documentation."""
        return {
            "id": str(self.id),
            "type": self.tool_type.value,
            "name": self.name,
            "description": self.description,
            "requires_confirmation": self.requires_confirmation,
            "max_timeout": self.max_timeout,
        }


class ToolExecutionError(Exception):
    """Error during tool execution."""
    
    def __init__(self, tool_type: ToolType, message: str, details: Optional[Dict] = None):
        self.tool_type = tool_type
        self.details = details or {}
        super().__init__(f"[{tool_type.value}] {message}")


class ToolManager:
    """
    Central manager for all security tools.
    
    Hermes communicates ONLY with ToolManager.
    ToolManager handles tool lifecycle, execution, and results.
    """
    
    def __init__(self):
        self._tools: Dict[ToolType, BaseTool] = {}
        self._execution_history: List[Dict[str, Any]] = []
    
    def register_tool(self, tool: BaseTool) -> None:
        """
        Register a tool implementation.
        
        Args:
            tool: Tool instance implementing BaseTool
        """
        self._tools[tool.tool_type] = tool
    
    def get_tool(self, tool_type: ToolType) -> Optional[BaseTool]:
        """
        Get registered tool by type.
        
        Args:
            tool_type: Type of tool
            
        Returns:
            Tool instance or None
        """
        return self._tools.get(tool_type)
    
    def list_tools(self) -> List[Dict[str, Any]]:
        """
        List all registered tools.
        
        Returns:
            List of tool metadata
        """
        return [tool.get_metadata() for tool in self._tools.values()]
    
    async def execute_tool(self, request: ToolRequest) -> ToolResult:
        """
        Execute a tool by type.
        
        This is the main entry point for Hermes.
        
        Args:
            request: Tool execution request
            
        Returns:
            Tool execution result
            
        Raises:
            ToolExecutionError: If tool not found or execution fails
        """
        tool = self.get_tool(request.tool_type)
        if not tool:
            raise ToolExecutionError(
                request.tool_type,
                f"Tool {request.tool_type.value} not registered"
            )
        
        # Check prerequisites
        if not await tool.check_prerequisites():
            raise ToolExecutionError(
                request.tool_type,
                "Tool prerequisites not met"
            )
        
        # Validate target
        if not await tool.validate_target(request.target):
            raise ToolExecutionError(
                request.tool_type,
                f"Target {request.target} not valid for this tool"
            )
        
        # Execute
        result = await tool.execute(request)
        
        # Log execution
        self._execution_history.append({
            "tool_type": request.tool_type.value,
            "target": request.target,
            "timestamp": datetime.utcnow().isoformat(),
            "success": result.success,
            "execution_time_ms": result.execution_time_ms,
        })
        
        return result
    
    async def execute_tools_parallel(
        self,
        requests: List[ToolRequest],
        max_concurrent: int = 3,
    ) -> List[ToolResult]:
        """
        Execute multiple tools in parallel.
        
        Args:
            requests: List of tool requests
            max_concurrent: Maximum concurrent executions
            
        Returns:
            List of results
        """
        import asyncio
        
        semaphore = asyncio.Semaphore(max_concurrent)
        
        async def execute_with_limit(request: ToolRequest) -> ToolResult:
            async with semaphore:
                return await self.execute_tool(request)
        
        tasks = [execute_with_limit(req) for req in requests]
        return await asyncio.gather(*tasks, return_exceptions=True)
    
    def get_execution_history(
        self,
        tool_type: Optional[ToolType] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """
        Get execution history.
        
        Args:
            tool_type: Filter by tool type
            limit: Maximum results
            
        Returns:
            List of execution records
        """
        history = self._execution_history
        if tool_type:
            history = [h for h in history if h["tool_type"] == tool_type.value]
        return history[-limit:]
