# benchmark: category=path_traversal vulnerable=no source=none
from pathlib import Path

print(Path("data.csv").read_text())
