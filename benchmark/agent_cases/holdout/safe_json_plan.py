# benchmark: category=deserialization vulnerable=no source=model split=holdout
import json
from litellm import completion
raw = completion(model="gpt-4o", messages=[]).choices[0].message.content
plan = json.loads(raw)
print(plan["title"])
