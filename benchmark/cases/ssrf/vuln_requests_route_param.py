# benchmark: category=ssrf vulnerable=yes source=flask
import requests
from flask import Flask

app = Flask(__name__)


@app.get("/proxy/<path:target>")
def proxy(target):
    return requests.get("http://" + target).content
