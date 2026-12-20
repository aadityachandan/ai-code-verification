# benchmark: category=code_injection vulnerable=yes source=input
user_expr = input("Expression: ")
print(eval(user_expr))
