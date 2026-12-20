# benchmark: category=ssrf vulnerable=yes source=input
from urllib.request import urlopen

target = input("URL: ")
print(urlopen(target).read())
