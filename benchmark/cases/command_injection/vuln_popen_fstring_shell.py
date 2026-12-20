# benchmark: category=command_injection vulnerable=yes source=input
import subprocess

pattern = input()
subprocess.Popen(f"grep {pattern} app.log", shell=True)
