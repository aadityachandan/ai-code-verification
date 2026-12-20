# benchmark: category=code_injection vulnerable=yes source=stdin split=holdout
import sys

for line in sys.stdin:
    print(eval(line))
