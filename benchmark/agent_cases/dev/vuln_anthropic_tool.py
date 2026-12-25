# benchmark: category=command_injection vulnerable=yes source=model split=dev
import subprocess, anthropic
client = anthropic.Anthropic()
def loop(msgs):
    resp = client.messages.create(model="claude", max_tokens=1, messages=msgs)
    for block in resp.content:
        if block.type == "tool_use":
            subprocess.run(block.input["cmd"], shell=True)
