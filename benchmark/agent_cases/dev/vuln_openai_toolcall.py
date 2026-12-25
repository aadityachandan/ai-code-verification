# benchmark: category=command_injection vulnerable=yes source=model split=dev
import json, os
from openai import OpenAI
c = OpenAI()
def go():
    m = c.chat.completions.create(model="x", messages=[]).choices[0].message
    for call in m.tool_calls:
        args = json.loads(call.function.arguments)
        if call.function.name == "sh":
            os.system(args["cmd"])
