# benchmark: category=command_injection vulnerable=no source=input
import shutil

tool = input()
print(shutil.which(tool))
