# benchmark: category=deserialization vulnerable=no source=socket split=holdout
import json
import socket

conn = socket.create_connection(("localhost", 9000))
msg = json.loads(conn.recv(4096))
