# benchmark: category=sql_injection vulnerable=yes source=input
import sqlite3

cur = sqlite3.connect("app.db").cursor()
uid = input()
cur.execute(f"SELECT * FROM users WHERE id = {uid}")
