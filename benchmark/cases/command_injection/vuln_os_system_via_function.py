# benchmark: category=command_injection vulnerable=yes source=input
import os


def run(command):
    os.system(command)


run(input())
