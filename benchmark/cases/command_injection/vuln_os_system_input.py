# benchmark: category=command_injection vulnerable=yes source=input
import os

os.system(input())
