# benchmark: category=path_traversal vulnerable=yes source=tool split=holdout
from llama_index.core.tools import FunctionTool
def save_report(filename: str, body: str) -> str:
    with open(f"reports/{filename}", "w") as handle:
        handle.write(body)
    return "saved"
tool = FunctionTool.from_defaults(fn=save_report)
