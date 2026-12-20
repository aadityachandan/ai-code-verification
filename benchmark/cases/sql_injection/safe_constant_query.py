# benchmark: category=sql_injection vulnerable=no source=none
import sqlite3

cur = sqlite3.connect("app.db").cursor()
cur.execute("SELECT COUNT(*) FROM users")
