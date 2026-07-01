"""
HTTP Tool - HTTP security testing via curl.
"""

import asyncio
from typing import Any, Dict, List, Optional

from .manager import BaseTool, ToolRequest, ToolResult, ToolType


class HTTPTool(BaseTool):
    """
    HTTP security analysis tool.
    
    Uses curl to analyze HTTP headers, cookies, CORS, etc.
    """
    
    tool_type = ToolType.HTTP
    name = "HTTP Security Analyzer"
    description = "Analyzes HTTP headers, CORS, cookies, and security configurations"
    max_timeout = 60
    
    async def validate_target(self, target: str) -> bool:
        """Validate URL format."""
        return target.startswith(("http://", "https://"))
    
    async def build_command(self, request: ToolRequest) -> str:
        """Build curl command for security headers analysis."""
        params = request.parameters
        
        # Base curl command with silent mode and header capture
        cmd_parts = [
            "curl",
            "-s",  # Silent
            "-I",  # Headers only
            "-L",  # Follow redirects
            "--max-redirs", str(params.get("max_redirects", 5)),
            "--connect-timeout", str(params.get("connect_timeout", 10)),
            "--max-time", str(params.get("max_time", 30)),
        ]
        
        # Add user agent spoofing if requested
        if params.get("spoof_user_agent"):
            cmd_parts.extend(["-H", "User-Agent: Mozilla/5.0"])
        
        # Add custom headers
        for header in params.get("custom_headers", []):
            cmd_parts.extend(["-H", header])
        
        # Add target URL
        cmd_parts.append(request.target)
        
        return " ".join(f'"{p}"' if " " in p else p for p in cmd_parts)
    
    async def parse_output(self, raw_output: str, exit_code: int) -> Dict[str, Any]:
        """Parse HTTP headers into structured data."""
        headers = {}
        status_code = None
        server = None
        
        for line in raw_output.split("\n"):
            line = line.strip()
            if not line:
                continue
            
            # Parse status line
            if line.startswith("HTTP"):
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        status_code = int(parts[1])
                    except ValueError:
                        pass
            
            # Parse headers
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()
        
        # Extract security-relevant headers
        security_headers = {
            "strict_transport_security": headers.get("strict-transport-security"),
            "content_security_policy": headers.get("content-security-policy"),
            "x_frame_options": headers.get("x-frame-options"),
            "x_content_type_options": headers.get("x-content-type-options"),
            "referrer_policy": headers.get("referrer-policy"),
            "permissions_policy": headers.get("permissions-policy"),
            "server": headers.get("server"),
            "x_powered_by": headers.get("x-powered-by"),
            "set_cookie": headers.get("set-cookie"),
            "access_control_allow_origin": headers.get("access-control-allow-origin"),
            "access_control_allow_methods": headers.get("access-control-allow-methods"),
        }
        
        return {
            "status_code": status_code,
            "headers": headers,
            "security_headers": security_headers,
            "missing_security_headers": self._identify_missing_headers(security_headers),
        }
    
    def _identify_missing_headers(self, headers: Dict[str, Optional[str]]) -> List[str]:
        """Identify missing security headers."""
        critical_headers = [
            "strict_transport_security",
            "x_frame_options",
            "x_content_type_options",
            "content_security_policy",
        ]
        
        missing = []
        for header in critical_headers:
            if not headers.get(header):
                missing.append(header)
        
        return missing
    
    async def execute(self, request: ToolRequest) -> ToolResult:
        """Execute curl and return structured result."""
        import time
        
        command = await self.build_command(request)
        
        start_time = time.time()
        
        try:
            # Execute curl
            process = await asyncio.create_subprocess_shell(
                command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            
            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(),
                    timeout=self.max_timeout,
                )
                
                exit_code = process.returncode
                raw_output = stdout.decode("utf-8", errors="ignore")
                errors = stderr.decode("utf-8", errors="ignore").split("\n")
                errors = [e for e in errors if e.strip()]
                
            except asyncio.TimeoutError:
                process.kill()
                return ToolResult(
                    tool_type=self.tool_type,
                    command=command,
                    raw_output="",
                    exit_code=-1,
                    execution_time_ms=int((time.time() - start_time) * 1000),
                    errors=["Command timed out"],
                )
            
            execution_time_ms = int((time.time() - start_time) * 1000)
            parsed_data = await self.parse_output(raw_output, exit_code)
            
            return ToolResult(
                tool_type=self.tool_type,
                command=command,
                raw_output=raw_output,
                exit_code=exit_code,
                execution_time_ms=execution_time_ms,
                parsed_data=parsed_data,
                errors=errors,
            )
            
        except Exception as e:
            return ToolResult(
                tool_type=self.tool_type,
                command=command,
                raw_output=str(e),
                exit_code=-1,
                execution_time_ms=int((time.time() - start_time) * 1000),
                errors=[str(e)],
            )
