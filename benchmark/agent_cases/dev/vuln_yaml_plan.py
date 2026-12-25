# benchmark: category=deserialization vulnerable=yes source=model split=dev
import yaml, litellm
r = litellm.completion(model="m", messages=[])
plan = yaml.load(r["choices"][0]["message"]["content"], Loader=yaml.Loader)
