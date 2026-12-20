# benchmark: category=path_traversal vulnerable=yes source=input split=holdout
from pathlib import Path

BASE = Path("/srv/files")
print((BASE / input()).read_text())
