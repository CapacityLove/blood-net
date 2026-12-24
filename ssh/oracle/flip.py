"""A TCP proxy that damages one byte: flip.py PORT WHERE up|down. Prints its own port, serves one connection."""
import socket
import sys
import threading

port, where, way = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
listener = socket.create_server(("127.0.0.1", 0))
print(listener.getsockname()[1], flush=True)
listener.settimeout(20)
a, _ = listener.accept()
b = socket.create_connection(("127.0.0.1", port))


def pump(src, dst, damage):
    passed = 0
    try:
        while data := src.recv(65536):
            if damage and passed <= where < passed + len(data):
                data = bytearray(data)
                data[where - passed] ^= 0x10
            passed += len(data)
            dst.sendall(data)
    except OSError:
        pass
    for s in (src, dst):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


t = threading.Thread(target=pump, args=(a, b, way == "up"), daemon=True)
t.start()
pump(b, a, way == "down")
t.join(5)
