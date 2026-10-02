"""Two transparent TCP listeners on every address, port 443, standing in for
an engine. Each accepted connection is told who it came from and where it was
going, which is what shows that neither address was rewritten."""
import socket
import threading

IP_TRANSPARENT = 19
IPV6_TRANSPARENT = 75


def serve(family, level, option, any_address):
    listener = socket.socket(family, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.setsockopt(level, option, 1)
    if family == socket.AF_INET6:
        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    listener.bind((any_address, 443))
    listener.listen(16)
    while True:
        connection, peer = listener.accept()
        local = connection.getsockname()
        connection.sendall(('peer=%s local=%s\n' % (peer[0], local[0])).encode())
        connection.close()


threading.Thread(target=serve, args=(socket.AF_INET, socket.SOL_IP, IP_TRANSPARENT, '0.0.0.0'), daemon=True).start()
serve(socket.AF_INET6, socket.IPPROTO_IPV6, IPV6_TRANSPARENT, '::')
