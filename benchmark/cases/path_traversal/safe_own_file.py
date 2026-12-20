# benchmark: category=path_traversal vulnerable=no source=none
with open(__file__) as f:
    print(len(f.read()))
