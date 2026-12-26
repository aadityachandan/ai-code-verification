# benchmark: category=code_injection vulnerable=yes source=model split=dev
from langchain_core.prompts import ChatPromptTemplate
from langchain_openai import ChatOpenAI
from langchain_core.output_parsers import StrOutputParser
class Calc:
    def __init__(self):
        self.pipe = ChatPromptTemplate.from_template("x {q}") | ChatOpenAI() | StrOutputParser()
    def solve(self, q):
        out = self.pipe.invoke({"q": q})
        return eval(out)
