# benchmark: category=xss vulnerable=yes source=flask
from flask import Flask, request

app = Flask(__name__)


@app.route("/search")
def search():
    q = request.args.get("q", "")
    return f"<p>Results for {q}</p>"
