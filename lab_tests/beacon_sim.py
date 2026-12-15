
import socket, sys, time, datetime
host = sys.argv[1]
interval = float(sys.argv[2]) if len(sys.argv) > 2 else 30
count = int(sys.argv[3]) if len(sys.argv) > 3 else 40
print("START", datetime.datetime.now())
for _ in range(count):
    try:
        s = socket.create_connection((host, 8000), timeout=3); s.close()
    except OSError:
        pass
    time.sleep(interval)
print("END", datetime.datetime.now())
