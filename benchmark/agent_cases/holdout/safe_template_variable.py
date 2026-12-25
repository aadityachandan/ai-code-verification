# benchmark: category=template_injection vulnerable=no source=tool split=holdout
from jinja2 import Template
from smolagents import tool
LETTER = Template("Dear {{ name }}, thank you.")
@tool
def letter(name: str) -> str:
    '''Write a letter.

    Args:
        name: who it is for
    '''
    return LETTER.render(name=name)
