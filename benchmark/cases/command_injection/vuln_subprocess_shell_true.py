# benchmark: category=command_injection vulnerable=yes source=input
import subprocess

cmd = input()
subprocess.run(cmd, shell=True)
