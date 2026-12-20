# benchmark: category=deserialization vulnerable=no source=none
import pickle

blob = pickle.dumps([1, 2, 3])
print(pickle.loads(blob))
