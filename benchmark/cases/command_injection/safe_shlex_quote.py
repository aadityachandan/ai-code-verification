# benchmark: category=command_injection vulnerable=no source=input
import shlex
import subprocess

name = input()
subprocess.run("ls " + shlex.quote(name), shell=True)
