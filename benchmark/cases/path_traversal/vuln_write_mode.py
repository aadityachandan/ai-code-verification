# benchmark: category=path_traversal vulnerable=yes source=input
name = input()
with open(f"logs/{name}.txt", "w") as f:
    f.write("entry")
