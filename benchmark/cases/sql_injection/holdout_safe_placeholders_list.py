# benchmark: category=sql_injection vulnerable=no source=input split=holdout
import sqlite3

cur = sqlite3.connect("app.db").cursor()
ids = [int(x) for x in input().split(",")]
marks = ",".join("?" * len(ids))
cur.execute(f"SELECT * FROM users WHERE id IN ({marks})", ids)
