# benchmark: category=sql_injection vulnerable=yes source=input
import sqlite3

cur = sqlite3.connect("app.db").cursor()
email = input()
cur.execute("UPDATE users SET email = '" + email + "' WHERE id = 1")
