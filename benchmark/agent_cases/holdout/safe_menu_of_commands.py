# benchmark: category=command_injection vulnerable=no source=model split=holdout
import subprocess
from anthropic import Anthropic
COMMANDS = {"disk": "df -h", "memory": "free -m"}
choice = Anthropic().messages.create(model="m", max_tokens=5, messages=[]).content[0].text
command = COMMANDS.get(choice.strip(), "uptime")
subprocess.run(command, shell=True)
