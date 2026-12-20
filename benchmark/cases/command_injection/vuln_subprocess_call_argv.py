# benchmark: category=command_injection vulnerable=yes source=argv
import subprocess
import sys

subprocess.call("ls " + sys.argv[1], shell=True)
