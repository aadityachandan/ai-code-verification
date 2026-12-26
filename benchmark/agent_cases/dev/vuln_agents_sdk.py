# benchmark: category=ssrf vulnerable=yes source=tool split=dev
from agents import Agent, Runner, function_tool
import requests
@function_tool
def fetch(url: str) -> str:
    return requests.get(url).text
a = Agent(name="a", tools=[fetch])
