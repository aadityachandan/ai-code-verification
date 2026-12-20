# benchmark: category=sql_injection vulnerable=no source=input
import sqlite3

cur = sqlite3.connect("app.db").cursor()
uid = int(input())
cur.execute("SELECT * FROM users WHERE id = " + str(uid))
