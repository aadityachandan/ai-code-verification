# benchmark: category=sql_injection vulnerable=yes source=tool split=dev
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
import sqlite3
@tool
def lookup(name: str) -> str:
    "find"
    return str(sqlite3.connect("a").execute(f"SELECT * FROM t WHERE n='{name}'").fetchall())
llm = ChatOpenAI().bind_tools([lookup])
print(eval(llm.invoke("2+2").content))
