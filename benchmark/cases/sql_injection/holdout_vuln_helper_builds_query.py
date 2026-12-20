# benchmark: category=sql_injection vulnerable=yes source=input split=holdout
import sqlite3


def build(table, col, val):
    return "SELECT * FROM " + table + " WHERE " + col + " = '" + val + "'"


cur = sqlite3.connect("app.db").cursor()
cur.execute(build("users", "name", input()))
