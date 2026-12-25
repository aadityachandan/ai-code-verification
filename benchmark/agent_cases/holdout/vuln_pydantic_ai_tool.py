# benchmark: category=ssrf vulnerable=yes source=tool split=holdout
import httpx
from pydantic_ai import Agent, RunContext
agent = Agent("openai:gpt-4o", deps_type=str)
@agent.tool
def fetch_page(ctx: RunContext[str], address: str) -> str:
    return httpx.get(address).text
