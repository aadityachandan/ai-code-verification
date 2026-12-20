# benchmark: category=code_injection vulnerable=no source=input
OPS = {"add": lambda a, b: a + b, "sub": lambda a, b: a - b}
op = input()
if op in OPS:
    print(OPS[op](4, 2))
