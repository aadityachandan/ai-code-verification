# benchmark: category=template_injection vulnerable=yes source=tool split=holdout
from jinja2 import Template
from smolagents import Tool
class Render(Tool):
    name = "render"
    description = "Render a letter"
    inputs = {"body": {"type": "string"}}
    output_type = "string"
    def forward(self, body: str) -> str:
        return Template(body).render(user="Ann")
