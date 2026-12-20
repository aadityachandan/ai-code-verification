# benchmark: category=deserialization vulnerable=yes source=argv split=holdout
import sys

import yaml

with open(sys.argv[1]) as f:
    cfg = yaml.load(f)
