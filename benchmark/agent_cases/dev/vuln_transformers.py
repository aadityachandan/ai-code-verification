# benchmark: category=code_injection vulnerable=yes source=model split=dev
from transformers import pipeline
gen = pipeline("text-generation", model="x")
out = gen("write python")[0]["generated_text"]
exec(out)
