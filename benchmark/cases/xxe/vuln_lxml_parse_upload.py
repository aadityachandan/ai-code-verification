# benchmark: category=xxe vulnerable=yes source=flask
from flask import Flask, request
from lxml import etree

app = Flask(__name__)


@app.post("/upload")
def upload():
    tree = etree.parse(request.files["doc"])
    return str(len(tree.getroot()))
