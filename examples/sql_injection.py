import sqlite3


def find_user(con, name):
    # The name is pasted into the query, so a quote in it changes the query.
    return con.execute(f"SELECT id, email FROM users WHERE name = '{name}'").fetchall()


if __name__ == "__main__":
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE users (id INTEGER, name TEXT, email TEXT)")
    print(find_user(con, input("Name: ")))
