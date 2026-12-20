# benchmark: category=command_injection vulnerable=no source=input
import subprocess

ALLOWED = {"status", "log", "diff"}
sub = input()
if sub in ALLOWED:
    subprocess.run(["git", sub])
