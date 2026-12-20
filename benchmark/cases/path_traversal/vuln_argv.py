# benchmark: category=path_traversal vulnerable=yes source=argv
import sys

with open(sys.argv[1]) as f:
    print(f.read())
