# benchmark: category=path_traversal vulnerable=no source=input
import os

BASE = "/srv/files"
name = os.path.basename(input())
print(open(os.path.join(BASE, name)).read())
