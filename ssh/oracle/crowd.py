"""Connections that never log in: crowd.py PORT PID COUNT SECONDS. The server PID must close them all within SECONDS, without
spending more than half a second of processor time, although it may be out of descriptors."""
import os
import socket
import sys
import time

port, pid, count, seconds = (int(a) for a in sys.argv[1:])


def spent():
    fields = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


before = spent()
end = time.time() + seconds
crowd = [socket.create_connection(("127.0.0.1", port)) for _ in range(count)]
for s in crowd:
    while True:
        s.settimeout(max(end - time.time(), 0.01))
        try:
            if not s.recv(65536):
                break
        except TimeoutError:
            sys.exit("a connection is still open")
        except ConnectionResetError:
            break
used = spent() - before
print("processor", used)
sys.exit(used > 0.5)
