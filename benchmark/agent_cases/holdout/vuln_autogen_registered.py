# benchmark: category=code_injection vulnerable=yes source=tool split=holdout
from autogen import AssistantAgent, UserProxyAgent, register_function
def calculate(formula: str) -> str:
    return str(eval(formula))
helper = AssistantAgent("helper")
user = UserProxyAgent("user")
register_function(calculate, caller=helper, executor=user, name="calculate", description="math")
