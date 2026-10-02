"""server.py UID PORT: an ordinary TCP server owned by UID, as an app would
run one. It tells each client the address it was reached from."""
import os
import socket
import sys

uid = int(sys.argv[1])
port = int(sys.argv[2])
os.setgid(uid)
os.setuid(uid)
listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(('0.0.0.0', port))
listener.listen(8)
while True:
    connection, peer = listener.accept()
    connection.sendall(('served peer=%s\n' % peer[0]).encode())
    connection.close()
