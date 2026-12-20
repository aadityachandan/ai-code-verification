# benchmark: category=code_injection vulnerable=yes source=input
def read_expr():
    data = input()
    return data


print(eval(read_expr()))
