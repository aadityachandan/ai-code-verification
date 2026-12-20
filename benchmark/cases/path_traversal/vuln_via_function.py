# benchmark: category=path_traversal vulnerable=yes source=input
def read(path):
    with open(path) as f:
        return f.read()


print(read(input()))
