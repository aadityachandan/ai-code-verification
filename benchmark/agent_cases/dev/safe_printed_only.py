# benchmark: category=code_injection vulnerable=no source=model split=dev
import anthropic
client = anthropic.Anthropic()
reply = client.messages.create(model="m", max_tokens=10, messages=[]).content[0].text
print(reply)
exec("print('done')")
