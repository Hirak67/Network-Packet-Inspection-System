
import socket, sys, datetime
host = sys.argv[1]
mb = int(sys.argv[2]) if len(sys.argv) > 2 else 200
print("START", datetime.datetime.now())
s = socket.create_connection((host, 8000)); chunk = b"x" * 65536
for _ in range(mb * 16): s.sendall(chunk)
s.close(); print("END", datetime.datetime.now())
