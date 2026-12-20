# benchmark: category=sql_injection vulnerable=yes source=input split=holdout
import sqlite3

import pandas as pd

conn = sqlite3.connect("app.db")
region = input()
df = pd.read_sql("SELECT * FROM sales WHERE region = '" + region + "'", conn)
