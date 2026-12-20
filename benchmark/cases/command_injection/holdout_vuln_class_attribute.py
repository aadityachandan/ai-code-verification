# benchmark: category=command_injection vulnerable=yes source=input split=holdout
import os


class Job:
    def __init__(self):
        self.cmd = input()

    def start(self):
        os.system(self.cmd)


Job().start()
