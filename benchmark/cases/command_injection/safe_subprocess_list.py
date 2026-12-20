# benchmark: category=command_injection vulnerable=no source=input
import subprocess

host = input()
subprocess.run(["ping", "-c", "1", host])
