# benchmark: category=code_injection vulnerable=yes source=model split=holdout
from openai import OpenAI
api = OpenAI(base_url="http://localhost:8000/v1")
def complete(prompt, model="local"):
    out = api.chat.completions.create(model=model, messages=[{"role": "user", "content": prompt}])
    return out.choices[0].message.content
def calculator(expression):
    return eval(complete(f"Turn into python: {expression}"))
