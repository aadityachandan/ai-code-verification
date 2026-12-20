# benchmark: category=template_injection vulnerable=yes source=flask
from flask import Flask, request
from jinja2 import Environment

app = Flask(__name__)
env = Environment()


@app.post("/render")
def render():
    return env.from_string(request.form["body"]).render()
