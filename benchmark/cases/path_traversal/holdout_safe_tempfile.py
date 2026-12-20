# benchmark: category=path_traversal vulnerable=no source=none split=holdout
import tempfile

with tempfile.NamedTemporaryFile("w") as f:
    f.write("data")
