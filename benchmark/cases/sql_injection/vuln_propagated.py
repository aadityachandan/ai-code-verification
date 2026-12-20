# benchmark: category=sql_injection vulnerable=yes source=input
import sqlite3

cur = sqlite3.connect("app.db").cursor()
raw = input()
term = raw
cur.execute("SELECT * FROM products WHERE title LIKE '%" + term + "%'")
