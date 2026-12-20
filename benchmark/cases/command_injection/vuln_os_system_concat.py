# benchmark: category=command_injection vulnerable=yes source=input
import os

host = input("Host: ")
os.system("ping -c 1 " + host)
