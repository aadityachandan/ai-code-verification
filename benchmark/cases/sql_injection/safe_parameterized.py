# benchmark: category=sql_injection vulnerable=no source=input
import sqlite3

cur = sqlite3.connect("app.db").cursor()
name = input()
cur.execute("SELECT * FROM users WHERE name = ?", (name,))
