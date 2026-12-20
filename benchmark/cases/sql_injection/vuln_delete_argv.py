# benchmark: category=sql_injection vulnerable=yes source=argv
import sqlite3
import sys

cur = sqlite3.connect("app.db").cursor()
cur.execute("DELETE FROM sessions WHERE token = '" + sys.argv[1] + "'")
