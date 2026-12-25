# benchmark: category=sql_injection vulnerable=yes source=model split=holdout
import sqlite3
import ollama
def ask(question):
    reply = ollama.chat(model="llama3", messages=[{"role": "user", "content": question}])
    query = reply["message"]["content"]
    return sqlite3.connect("shop.db").execute(query).fetchall()
