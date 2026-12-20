# benchmark: category=deserialization vulnerable=yes source=input
import jsonpickle

obj = jsonpickle.decode(input())
