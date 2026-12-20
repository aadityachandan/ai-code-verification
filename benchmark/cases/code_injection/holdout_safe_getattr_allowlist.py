# benchmark: category=code_injection vulnerable=no source=input split=holdout
import math

name = input()
if name in ("sqrt", "floor", "ceil"):
    print(getattr(math, name)(9.5))
