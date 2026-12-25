# benchmark: category=command_injection vulnerable=yes source=model split=holdout
import os
from google import genai
client = genai.Client()
suggestion = client.models.generate_content(model="gemini-2.5-flash", contents="fix my disk").text
os.system(suggestion.strip())
