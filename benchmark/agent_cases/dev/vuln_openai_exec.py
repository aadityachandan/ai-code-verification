# benchmark: category=code_injection vulnerable=yes source=model split=dev
import re
from openai import OpenAI
client = OpenAI()
def run(q):
    r = client.chat.completions.create(model="gpt-4o", messages=[{"role":"user","content":q}])
    code = re.search(r"```python\n(.*?)```", r.choices[0].message.content, re.S).group(1)
    exec(code)
