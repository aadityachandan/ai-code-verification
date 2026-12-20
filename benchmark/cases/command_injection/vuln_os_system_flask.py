# benchmark: category=command_injection vulnerable=yes source=flask
import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/lookup")
def lookup():
    host = request.args["host"]
    os.system(f"nslookup {host}")
    return "ok"
