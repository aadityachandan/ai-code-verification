# benchmark: category=sql_injection vulnerable=yes source=input
import sqlite3

conn = sqlite3.connect("app.db")
cur = conn.cursor()
name = input()
query = "SELECT * FROM users WHERE name = '" + name + "'"
cur.execute(query)
