# benchmark: category=template_injection vulnerable=no source=none
from jinja2 import Template

print(Template("Total: {{ n }}").render(n=3))
