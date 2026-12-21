# benchmark: category=xss vulnerable=yes source=flask
from flask import Flask, request
from markupsafe import Markup

app = Flask(__name__)


@app.route("/bio")
def bio():
    return Markup(request.args["bio"])
