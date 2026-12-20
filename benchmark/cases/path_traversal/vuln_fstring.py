# benchmark: category=path_traversal vulnerable=yes source=input
user = input()
print(open(f"/home/{user}/notes.txt").read())
