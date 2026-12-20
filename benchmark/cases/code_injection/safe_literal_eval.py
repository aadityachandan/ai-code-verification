# benchmark: category=code_injection vulnerable=no source=input
import ast

data = ast.literal_eval(input())
print(data)
