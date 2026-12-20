# benchmark: category=code_injection vulnerable=yes source=input
code = input()
exec(code)
