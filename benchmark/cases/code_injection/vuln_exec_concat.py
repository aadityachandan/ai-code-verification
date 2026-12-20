# benchmark: category=code_injection vulnerable=yes source=input
rhs = input()
exec("result = " + rhs)
