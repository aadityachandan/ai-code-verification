# benchmark: category=path_traversal vulnerable=yes source=input split=holdout
import shutil

dest = input()
shutil.copy("report.pdf", dest)
