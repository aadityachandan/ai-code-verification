# benchmark: category=code_injection vulnerable=yes source=input split=holdout
snippet = input()
code_obj = compile(snippet, "<user>", "exec")
exec(code_obj)
