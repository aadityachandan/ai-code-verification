# benchmark: category=path_traversal vulnerable=yes source=argv split=holdout
import sys
import tarfile

with tarfile.open(sys.argv[1]) as tar:
    tar.extractall("/srv/unpacked")
