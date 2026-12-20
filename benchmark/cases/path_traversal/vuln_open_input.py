# benchmark: category=path_traversal vulnerable=yes source=input
filename = input()
print(open(filename).read())
