# benchmark: category=command_injection vulnerable=no source=tool split=holdout
import subprocess
from crewai.tools import tool
@tool("word count")
def word_count(text: str) -> str:
    '''Count words'''
    return subprocess.run(["wc", "-w"], input=text, capture_output=True, text=True).stdout
