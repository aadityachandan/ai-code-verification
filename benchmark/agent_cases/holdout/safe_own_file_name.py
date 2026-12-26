# benchmark: category=path_traversal vulnerable=no source=tool split=holdout
import uuid
from langchain_core.tools import tool
@tool
def save(text: str) -> str:
    "Save text"
    name = f"out/{uuid.uuid4().hex}.txt"
    with open(name, "w") as f:
        f.write(text)
    return name
