# benchmark: category=xxe vulnerable=no source=none
from lxml import etree

root = etree.fromstring(b"<cfg><debug>0</debug></cfg>")
print(root.findtext("debug"))
