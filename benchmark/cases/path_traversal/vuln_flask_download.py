# benchmark: category=path_traversal vulnerable=yes source=flask
import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/download")
def download():
    path = os.path.join("uploads", request.args["file"])
    with open(path, "rb") as f:
        return f.read()
