"""
DNS Tool - DNS reconnaissance via dig.
"""

import asyncio
from typing import Any, Dict, List, Optional

from .manager import BaseTool, ToolRequest, ToolResult, ToolType


class DNSTool(BaseTool):
    """
    DNS reconnaissance tool.
    
    Uses dig to perform DNS queries and enumerate records.
    """
    
    tool_type = ToolType.DNS
    name = "DNS Reconnaissance"
    description = "Enumerates DNS records and DNSSEC status"
    max_timeout = 30
    
    async def validate_target(self, target: str) -> bool:
        """Validate domain format."""
        # Remove protocol if present
        if "://" in target:
            target = target.split("://")[1].split("/")[0]
        
        # Check for valid domain (simple check)
        return "." in target and len(target) > 3
    
    async def build_command(self, request: ToolRequest) -> str:
        """Build dig command based on parameters."""
        params = request.parameters
        
        # Get domain from target
        domain = request.target
        if "://" in domain:
            domain = domain.split("://")[1].split("/")[0]
        
        record_types = params.get("record_types", ["A", "MX", "NS", "TXT", "CNAME", "SOA"])
        
        commands = []
        
        # Build commands for each record type
        for record_type in record_types:
            cmd_parts = [
                "dig",
                "+short",
                "+time=10",
                domain,
                record_type,
            ]
            commands.append(" ".join(cmd_parts))
        
        # Add DNSSEC query
        if params.get("check_dnssec", True):
            cmd_parts = [
                "dig",
                "+dnssec",
                "+short",
                domain,
                "DNSKEY",
            ]
            commands.append(" ".join(cmd_parts))
        
        # Join with semicolon for sequential execution
        return "; ".join(commands)
    
    async def parse_output(self, raw_output: str, exit_code: int) -> Dict[str, Any]:
        """Parse dig output into structured data."""
        records: Dict[str, List[str]] = {}
        current_type = "unknown"
        
        for line in raw_output.split("\n"):
            line = line.strip()
            if not line:
                continue
            
            # Simple heuristic to categorize
            if line.startswith(";"):
                continue  # Comment
            
            if ":" in line and not line.startswith("("):
                # Likely a record
                if current_type not in records:
                    records[current_type] = []
                records[current_type].append(line)
            else:
                # May be an IP or value
                if current_type not in records:
                    records[current_type] = []
                records[current_type].append(line)
        
        return {
            "records": records,
            "record_count": sum(len(v) for v in records.values()),
        }
    
    async def execute(self, request: ToolRequest) -> ToolResult:
        """Execute dig and return structured result."""
        import time
        
        command = await self.build_command(request)
        
        start_time = time.time()
        
        try:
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
