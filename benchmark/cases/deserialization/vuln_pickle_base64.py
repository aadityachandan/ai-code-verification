# benchmark: category=deserialization vulnerable=yes source=input
import base64
import pickle

blob = input()
obj = pickle.loads(base64.b64decode(blob))
