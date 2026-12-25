# benchmark: category=command_injection vulnerable=no source=model split=holdout
import subprocess
from openai import OpenAI
client = OpenAI()
log = subprocess.run(["journalctl", "-n", "50"], capture_output=True, text=True).stdout
summary = client.chat.completions.create(model="m", messages=[{"role": "user", "content": log}])
print(summary.choices[0].message.content)
