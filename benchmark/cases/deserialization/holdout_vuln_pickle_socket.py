# benchmark: category=deserialization vulnerable=yes source=socket split=holdout
import pickle
import socket

srv = socket.socket()
srv.bind(("0.0.0.0", 9000))
srv.listen()
conn, _ = srv.accept()
obj = pickle.loads(conn.recv(4096))
