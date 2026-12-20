# benchmark: category=path_traversal vulnerable=yes source=flask split=holdout
from flask import Flask, request, send_file

app = Flask(__name__)


@app.route("/img")
def img():
    return send_file("static/" + request.args["name"])
