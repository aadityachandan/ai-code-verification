# benchmark: category=code_injection vulnerable=yes source=model split=holdout
import google.generativeai as genai
model = genai.GenerativeModel("gemini-pro")
def plot(question):
    answer = model.generate_content("Write matplotlib code: " + question)
    source = answer.text.replace("```python", "").replace("```", "")
    exec(source, {})
