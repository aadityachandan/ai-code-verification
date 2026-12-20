# benchmark: category=command_injection vulnerable=yes source=input
import os

name = input()
print(os.popen("cat " + name).read())
