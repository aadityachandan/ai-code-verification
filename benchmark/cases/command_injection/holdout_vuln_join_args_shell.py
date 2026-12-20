# benchmark: category=command_injection vulnerable=yes source=argv split=holdout
import subprocess
import sys

subprocess.run(" ".join(["convert"] + sys.argv[1:]), shell=True)
