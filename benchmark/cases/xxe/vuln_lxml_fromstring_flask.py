# benchmark: category=xxe vulnerable=yes source=flask
from flask import Flask, request
from lxml import etree

app = Flask(__name__)


@app.post("/import")
def import_xml():
    doc = etree.fromstring(request.data)
    return doc.findtext("title")
