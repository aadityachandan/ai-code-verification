# benchmark: category=path_traversal vulnerable=yes source=input
import os

BASE = "/srv/files"
path = os.path.join(BASE, input())
print(open(path).read())
