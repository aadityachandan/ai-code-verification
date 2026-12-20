# benchmark: category=path_traversal vulnerable=no source=input
FILES = {"readme": "README.md", "license": "LICENSE"}
key = input()
if key in FILES:
    print(open(FILES[key]).read())
