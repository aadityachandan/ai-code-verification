# benchmark: category=path_traversal vulnerable=yes source=tool split=dev
from langchain.tools import BaseTool
class Read(BaseTool):
    name = "read"
    def _run(self, path: str) -> str:
        return open("/data/" + path).read()
