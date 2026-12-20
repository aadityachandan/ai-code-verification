# benchmark: category=code_injection vulnerable=yes source=input
a = input()
b = a
c = b
result = eval(c)
