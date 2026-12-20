# benchmark: category=sql_injection vulnerable=yes source=input
import sqlite3

cur = sqlite3.connect("app.db").cursor()
name = input()
cur.execute("SELECT * FROM users WHERE name = '%s'" % name)
