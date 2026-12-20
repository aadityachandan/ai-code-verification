# benchmark: category=code_injection vulnerable=yes source=input split=holdout
class Plugin:
    def __init__(self, source):
        self.source = source

    def run(self):
        exec(self.source)


Plugin(input()).run()
