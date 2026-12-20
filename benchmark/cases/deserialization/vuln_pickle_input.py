# benchmark: category=deserialization vulnerable=yes source=input
import pickle

obj = pickle.loads(input().encode())
