# benchmark: category=sql_injection vulnerable=yes source=tool split=holdout
import sqlite3
from fastmcp import FastMCP
server = FastMCP("crm")
db = sqlite3.connect("crm.db")
@server.tool
def customers(city: str, limit: int = 10) -> list:
    cur = db.cursor()
    cur.execute("SELECT * FROM customers WHERE city = '%s' LIMIT %d" % (city, limit))
    return cur.fetchall()
