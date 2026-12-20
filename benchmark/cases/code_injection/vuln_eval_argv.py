# benchmark: category=code_injection vulnerable=yes source=argv
import sys

print(eval(sys.argv[1]))
