# benchmark: category=sql_injection vulnerable=yes source=flask
import sqlite3

from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def user():
    cur = sqlite3.connect("app.db").cursor()
    uid = request.args.get("id")
    cur.execute("SELECT * FROM users WHERE id = " + uid)
    return str(cur.fetchall())
