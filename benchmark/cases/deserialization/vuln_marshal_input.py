# benchmark: category=deserialization vulnerable=yes source=input
import marshal

code = marshal.loads(input().encode("latin-1"))
