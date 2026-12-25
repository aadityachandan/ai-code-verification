# benchmark: category=deserialization vulnerable=yes source=model split=holdout
import base64, pickle
from litellm import completion
raw = completion(model="gpt-4o", messages=[]).choices[0].message.content
state = pickle.loads(base64.b64decode(raw))
