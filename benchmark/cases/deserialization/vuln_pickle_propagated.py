# benchmark: category=deserialization vulnerable=yes source=input
import pickle

raw = input()
data = raw.encode()
obj = pickle.loads(data)
