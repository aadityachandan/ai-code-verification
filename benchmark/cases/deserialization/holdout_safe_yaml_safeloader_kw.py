# benchmark: category=deserialization vulnerable=no source=argv split=holdout
import sys

import yaml

with open(sys.argv[1]) as f:
    cfg = yaml.load(f, Loader=yaml.SafeLoader)
