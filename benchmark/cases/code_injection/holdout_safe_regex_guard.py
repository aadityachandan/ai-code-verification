# benchmark: category=code_injection vulnerable=no source=input split=holdout
import re

expr = input()
if not re.fullmatch(r"[0-9+*/ -]+", expr):
    raise SystemExit("invalid")
print(sum(int(t) for t in re.findall(r"[0-9]+", expr)))
