# benchmark: category=xxe vulnerable=no source=flask
import defusedxml.ElementTree as ET
from flask import Flask, request

app = Flask(__name__)


@app.post("/import")
def import_xml():
    return ET.fromstring(request.data).findtext("title")
