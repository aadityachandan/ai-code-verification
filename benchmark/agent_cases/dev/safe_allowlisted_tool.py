# benchmark: category=command_injection vulnerable=no source=tool split=dev
import subprocess
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")
ALLOWED = {"up": ["uptime"], "df": ["df", "-h"]}
@mcp.tool()
def status(name: str) -> str:
    if name not in ALLOWED:
        raise ValueError
    return subprocess.run(ALLOWED[name], capture_output=True).stdout
