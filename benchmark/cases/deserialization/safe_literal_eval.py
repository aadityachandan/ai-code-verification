# benchmark: category=deserialization vulnerable=no source=input
import ast

obj = ast.literal_eval(input())
