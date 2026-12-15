
import urllib.request, datetime
sites = ["example.com", "wikipedia.org", "python.org", "github.com", "mozilla.org",
         "kernel.org", "debian.org", "ubuntu.com", "apache.org", "gnu.org"]
print("START", datetime.datetime.now())
for s in sites:
    try:
        urllib.request.urlopen("https://" + s, timeout=5).read(100)
    except Exception:
        pass
print("END", datetime.datetime.now())
