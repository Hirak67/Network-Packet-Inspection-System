
import ipaddress
import subprocess
import sys

from config import INFRASTRUCTURE_IPS

SET_NAME = "blocked"


def _run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return r.returncode == 0, (r.stdout + r.stderr).strip()
    except FileNotFoundError:
        return False, f"{cmd[0]} not found (needs Linux + root)"
    except Exception as exc:
        return False, str(exc)


def _valid(ip):
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False
    return True


def setup():
    """Create the ipset and the iptables rule that drops it (safe to repeat)."""
    ok, msg = _run(["ipset", "create", SET_NAME, "hash:ip", "-exist"])
    if not ok:
        return False, msg
    check = ["iptables", "-C", "FORWARD", "-m", "set", "--match-set", SET_NAME, "src", "-j", "DROP"]
    if not _run(check)[0]:
        return _run(["iptables", "-I", "FORWARD", "1", "-m", "set",
                     "--match-set", SET_NAME, "src", "-j", "DROP"])
    return True, "firewall already set up"


def block(ip):
    if not _valid(ip):
        return False, "invalid IP"
    if ip in INFRASTRUCTURE_IPS:
        return False, "refusing to block the gateway/router"
    return _run(["ipset", "add", SET_NAME, ip, "-exist"])


def unblock(ip):
    if not _valid(ip):
        return False, "invalid IP"
    return _run(["ipset", "del", SET_NAME, ip, "-exist"])


def list_blocked():
    ok, out = _run(["ipset", "list", SET_NAME])
    if not ok:
        return []
    members = out.split("Members:")[-1].split()
    return [m for m in members if _valid(m)]


def run_nfqueue():
    """Optional: send only NEW connections to Python (never established traffic)."""
    from netfilterqueue import NetfilterQueue
    from scapy.all import IP
    _run(["iptables", "-I", "FORWARD", "2", "-m", "conntrack",
          "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
    _run(["iptables", "-A", "FORWARD", "-m", "conntrack", "--ctstate", "NEW",
          "-j", "NFQUEUE", "--queue-num", "1", "--queue-bypass"])
    bad_ips = set()   # load threat-intel destinations here

    def cb(pkt):
        ip = IP(pkt.get_payload())
        if ip.dst in bad_ips:
            pkt.drop()
            block(ip.src)
        else:
            pkt.accept()

    q = NetfilterQueue()
    q.bind(1, cb, max_len=8192)
    q.run()


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "setup":
        print(setup())
    elif cmd == "block" and len(sys.argv) > 2:
        print(block(sys.argv[2]))
    elif cmd == "unblock" and len(sys.argv) > 2:
        print(unblock(sys.argv[2]))
    elif cmd == "list":
        print(list_blocked())
    elif cmd == "nfqueue":
        run_nfqueue()
    else:
        print(__doc__)
