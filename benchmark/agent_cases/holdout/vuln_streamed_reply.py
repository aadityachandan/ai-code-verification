# benchmark: category=code_injection vulnerable=yes source=model split=holdout
from openai import OpenAI
client = OpenAI()
code = ""
for chunk in client.chat.completions.create(model="m", messages=[], stream=True):
    code += chunk.choices[0].delta.content or ""
exec(code)
