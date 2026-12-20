# benchmark: category=ssrf vulnerable=no source=none
import requests

resp = requests.get("https://api.github.com/rate_limit", timeout=5)
print(resp.json())
