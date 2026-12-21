# benchmark: category=template_injection vulnerable=yes source=input
from jinja2 import Template

tpl = input("template: ")
print(Template(tpl).render(user="bob"))
