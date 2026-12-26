# benchmark: category=sql_injection vulnerable=no source=tool split=dev
import sqlite3
from langchain_core.tools import tool
@tool
def find(name: str):
    "x"
    return sqlite3.connect("d").execute("SELECT * FROM t WHERE n = ?", (name,)).fetchall()
