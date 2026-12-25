# benchmark: category=command_injection vulnerable=yes source=tool split=dev
import subprocess
from mcp.server.fastmcp import FastMCP, Context
mcp = FastMCP("x")
@mcp.tool()
async def ping(host: str, count: int, ctx: Context) -> str:
    return subprocess.check_output(f"ping -c {count} {host}", shell=True).decode()
