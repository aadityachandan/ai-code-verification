# benchmark: category=ssrf vulnerable=no source=none
import requests


def ping_service(base_url):
    return requests.get(base_url + "/health", timeout=2).ok
