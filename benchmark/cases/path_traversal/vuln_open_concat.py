# benchmark: category=path_traversal vulnerable=yes source=input
name = input()
with open("/var/data/" + name) as f:
    print(f.read())
