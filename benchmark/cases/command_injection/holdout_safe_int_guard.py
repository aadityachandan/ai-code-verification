# benchmark: category=command_injection vulnerable=no source=input split=holdout
import subprocess

try:
    count = int(input())
except ValueError:
    count = 1
subprocess.run(f"seq {count}", shell=True)
