# benchmark: category=path_traversal vulnerable=no source=input
import os

BASE = os.path.realpath("/srv/files")
path = os.path.realpath(os.path.join(BASE, input()))
if not path.startswith(BASE + os.sep):
    raise PermissionError("outside base dir")
print(open(path).read())
