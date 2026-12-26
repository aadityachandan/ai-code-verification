# benchmark: category=ssrf vulnerable=no source=tool split=holdout
from urllib.parse import urlparse
import requests
from agents import function_tool
ALLOWED = {"api.example.com", "docs.example.com"}
@function_tool
def fetch(url: str) -> str:
    if urlparse(url).hostname not in ALLOWED:
        return "not allowed"
    return requests.get(url, allow_redirects=False).text
