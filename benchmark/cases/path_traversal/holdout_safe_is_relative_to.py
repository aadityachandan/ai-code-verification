# benchmark: category=path_traversal vulnerable=no source=input split=holdout
from pathlib import Path

BASE = Path("/srv/files").resolve()
target = (BASE / input()).resolve()
if not target.is_relative_to(BASE):
    raise PermissionError(target)
print(target.read_text())
