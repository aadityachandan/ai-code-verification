# benchmark: category=command_injection vulnerable=yes source=tool split=holdout
import subprocess
from crewai.tools import BaseTool
class Shell(BaseTool):
    name: str = "shell"
    description: str = "Run a command"
    def _run(self, command: str) -> str:
        done = subprocess.run(command, shell=True, capture_output=True, text=True)
        return done.stdout
