# benchmark: category=sql_injection vulnerable=no source=input
import sqlite3

ALLOWED_TABLES = {"users", "orders"}
cur = sqlite3.connect("app.db").cursor()
table = input()
if table not in ALLOWED_TABLES:
    raise ValueError("bad table")
cur.execute("SELECT * FROM " + table)
