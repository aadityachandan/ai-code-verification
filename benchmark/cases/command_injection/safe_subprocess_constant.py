# benchmark: category=command_injection vulnerable=no source=none
import subprocess

subprocess.run(["git", "status"])
