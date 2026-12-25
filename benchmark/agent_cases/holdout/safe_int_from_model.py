# benchmark: category=command_injection vulnerable=no source=model split=holdout
import subprocess
from openai import OpenAI
client = OpenAI()
answer = client.chat.completions.create(model="m", messages=[]).choices[0].message.content
seconds = int(answer)
subprocess.run(f"sleep {seconds}", shell=True)
