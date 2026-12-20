# benchmark: category=path_traversal vulnerable=no source=none
with open("config.json") as f:
    print(f.read())
