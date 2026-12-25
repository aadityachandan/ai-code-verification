# benchmark: category=command_injection vulnerable=no source=tool split=dev
import shlex, subprocess
from agents import function_tool
@function_tool
def count_lines(path: str) -> str:
    return subprocess.check_output("wc -l -- " + shlex.quote(path), shell=True).decode()
