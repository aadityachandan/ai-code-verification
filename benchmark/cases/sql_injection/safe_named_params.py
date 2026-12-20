# benchmark: category=sql_injection vulnerable=no source=input
import sqlite3

cur = sqlite3.connect("app.db").cursor()
email = input()
cur.execute("SELECT id FROM users WHERE email = :email", {"email": email})
