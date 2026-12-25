# benchmark: category=code_injection vulnerable=no source=model split=dev
import ast
from openai import OpenAI
client = OpenAI()
reply = client.chat.completions.create(model="m", messages=[]).choices[0].message.content
numbers = ast.literal_eval(reply)
print(sum(numbers))
