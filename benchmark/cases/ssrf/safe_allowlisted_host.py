# benchmark: category=ssrf vulnerable=no source=flask
import requests
from flask import Flask, abort, request

app = Flask(__name__)
FEEDS = {"news": "https://example.com/news.xml", "blog": "https://example.com/blog.xml"}


@app.route("/feed")
def feed():
    name = request.args["name"]
    if name not in FEEDS:
        abort(404)
    return requests.get(FEEDS[name], timeout=5).text
