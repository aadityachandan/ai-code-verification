# benchmark: category=code_injection vulnerable=yes source=input
name = input()
value = eval(f"compute_{name}()")
