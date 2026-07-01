"""
Discovery Tool - Directory enumeration via ffuf.
"""

import asyncio
from typing import Any, Dict, List, Optional

from .manager import BaseTool, ToolRequest, ToolResult, ToolType


class DiscoveryTool(BaseTool):
    """
    Directory and endpoint discovery tool.
    
    Uses ffuf for fast fuzzing of hidden directories and endpoints.
    """
    
    tool_type = ToolType.DISCOVERY
    name = "Directory Discovery"
    description = "Discovers hidden directories, endpoints, and files"
    max_timeout = 300
    requires_confirmation = True  # Can be noisy
    
    # Default wordlist (small subset for demo)
    DEFAULT_WORDLIST = [
        "admin", "api", "auth", "backup", "config", "dashboard",
        "debug", "dev", "docs", "graphql", "login", "rest",
        "swagger", "test", "api/v1", "api/v2", ".env", ".git",
        "robots.txt", "sitemap.xml", "phpinfo.php",
    ]
    
    async def validate_target(self, target: str) -> bool:
        """Validate URL format."""
        return target.startswith(("http://", "https://"))
    
    async def build_command(self, request: ToolRequest) -> str:
        """Build ffuf command."""
        params = request.parameters
        
        wordlist_file = params.get("wordlist_file")
        wordlist = params.get("wordlist", self.DEFAULT_WORDLIST)
        
        # Build wordlist content if no file provided
        if not wordlist_file:
            # Note: In production, this should write to a temp file
            # For now, we'll use a simplified approach
            wordlist_content = "\n".join(wordlist)
            # In real implementation: write to temp file
            wordlist_file = "/tmp/hermes_wordlist.txt"
        
        cmd_parts = [
            "ffuf",
            "-u", f"{request.target}/FUZZ",
            "-w", wordlist_file,
            "-mc", params.get("match_codes", "200,201,204,301,302,307,401,403,405"),
            "-fc", params.get("filter_codes", "404"),
            "-t", str(params.get("threads", 10)),
            "-timeout", str(params.get("timeout", 10)),
            "-s",  # Silent mode
            "-json",  # JSON output
        ]
        
        if params.get("recursion", False):
            cmd_parts.append("-recursion")
        
        if params.get("follow_redirects", False):
            cmd_parts.append("-r")
        
        return " ".join(cmd_parts)
    
    async def parse_output(self, raw_output: str, exit_code: int) -> Dict[str, Any]:
        """Parse ffuf JSON output."""
        import json
        
        discovered = []
        
        for line in raw_output.split("\n"):
            line = line.strip()
            if not line:
                continue
            
            try:
                result = json.loads(line)
                if result.get("status") == 200:
                    discovered.append({
                        "url": result.get("url"),
                        "status": result.get("status"),
                        "size": result.get("length"),
                        "words": result.get("words"),
                        "lines": result.get("lines"),
                    })
            except json.JSONDecodeError:
                continue
        
        return {
            "discovered_paths": discovered,
            "total_discovered": len(discovered),
            "interesting_paths": [
                d for d in discovered
                if any(keyword in d["url"].lower() for keyword in [
                    "admin", "api", "config", "debug", "env", "backup"
                ])
            ],
        }
    
    async def execute(self, request: ToolRequest) -> ToolResult:
        """Execute ffuf discovery."""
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
                    errors=["Discovery timed out"],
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
