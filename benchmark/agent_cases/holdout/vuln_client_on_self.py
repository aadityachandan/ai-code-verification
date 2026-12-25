# benchmark: category=command_injection vulnerable=yes source=model split=holdout
import subprocess
from anthropic import Anthropic
class Operator:
    def __init__(self):
        self.client = Anthropic()
        self.last = ""
    def think(self, goal):
        msg = self.client.messages.create(model="claude", max_tokens=500,
                                          messages=[{"role": "user", "content": goal}])
        self.last = msg.content[0].text
    def act(self):
        subprocess.Popen(self.last, shell=True)
