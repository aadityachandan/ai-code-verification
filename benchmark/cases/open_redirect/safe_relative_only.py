# benchmark: category=open_redirect vulnerable=no source=flask
from flask import Flask, abort, redirect, request

app = Flask(__name__)


@app.route("/login")
def login():
    nxt = request.args.get("next", "/")
    if not nxt.startswith("/") or nxt.startswith("//") or not nxt.isprintable():
        abort(400)
    return redirect(nxt)
