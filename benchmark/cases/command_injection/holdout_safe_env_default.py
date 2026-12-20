# benchmark: category=command_injection vulnerable=no source=none split=holdout
import subprocess

subprocess.run(["ls", "-la", "/var/log"], check=False)
