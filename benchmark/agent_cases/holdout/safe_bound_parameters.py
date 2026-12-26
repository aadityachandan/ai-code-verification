# benchmark: category=sql_injection vulnerable=no source=tool split=holdout
import sqlite3
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("orders")
@mcp.tool()
def orders(customer: str) -> list:
    con = sqlite3.connect("orders.db")
    return con.execute("SELECT id, total FROM orders WHERE customer = ?", [customer]).fetchall()
