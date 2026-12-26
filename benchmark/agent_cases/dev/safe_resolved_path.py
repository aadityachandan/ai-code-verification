# benchmark: category=path_traversal vulnerable=no source=tool split=dev
from pathlib import Path
from langchain_core.tools import tool
BASE = Path("/srv/notes").resolve()
@tool
def read_note(name: str) -> str:
    "Read a note"
    target = (BASE / name).resolve()
    if not target.is_relative_to(BASE):
        raise ValueError("outside the notes folder")
    return target.read_text()
