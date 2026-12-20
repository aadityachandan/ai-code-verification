# benchmark: category=deserialization vulnerable=yes source=argv
import pickle
import sys

with open(sys.argv[1], "rb") as f:
    obj = pickle.load(f)
