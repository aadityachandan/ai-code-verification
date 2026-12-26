# benchmark: category=path_traversal vulnerable=no source=tool split=holdout
import os
from pydantic_ai import Agent
agent = Agent("openai:gpt-4o")
@agent.tool_plain
def read_upload(name: str) -> str:
    safe = os.path.basename(name)
    with open(os.path.join("/srv/uploads", safe)) as f:
        return f.read()
