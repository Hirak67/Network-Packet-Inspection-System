
import queue
import random
import threading
import time
from dataclasses import dataclass

from config import SIM_ATTACK_START, SIM_ATTACKER, SIM_C2

try:
    from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, Raw
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False


@dataclass
class Packet:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    syn: bool = False       # TCP SYN (start of a new connection)
    tls: str = ""           # "" = n/a, "sni" = ClientHello with name, "nosni" = without


def parse_sni(data):
   
    try:
        if len(data) < 44 or data[0] != 0x16 or data[5] != 0x01:
            return None
        pos = 43                                  # 5 record + 4 handshake + 2 ver + 32 random
        pos += 1 + data[pos]                      # session id
        pos += 2 + int.from_bytes(data[pos:pos + 2], "big")   # cipher suites
        pos += 1 + data[pos]                      # compression methods
        if pos + 2 > len(data):
            return None
        ext_total = int.from_bytes(data[pos:pos + 2], "big")
        pos += 2
        end = pos + ext_total
        if end > len(data):
            return None                           # split over several packets: unknown
        while pos + 4 <= end:
            etype = int.from_bytes(data[pos:pos + 2], "big")
            elen = int.from_bytes(data[pos + 2:pos + 4], "big")
            if etype == 0:                        # server_name extension
                body = data[pos + 4:pos + 4 + elen]
                if len(body) >= 5:
                    nlen = int.from_bytes(body[3:5], "big")
                    return body[5:5 + nlen].decode("ascii", "ignore")
                return ""
            pos += 4 + elen
        return ""
    except Exception:
        return None


class Flow:
    def __init__(self, key):
        self.key = key
        self.packets = 0
        self.last_seen = time.monotonic()

    def update(self, packet):
        self.packets += 1
        self.last_seen = time.monotonic()



class CaptureWorker:
    """
    Packet capture runs in its own thread.
    Packets are placed into a bounded queue instead of sending
    one Qt signal per packet. This keeps the GUI responsive.
    """
    def __init__(self, packet_queue, interface, simulated=False, sim_attack=False):
        self.packet_queue = packet_queue
        self.interface = interface
        self.simulated = simulated
        self.sim_attack = sim_attack
        self.running = False
        self.thread = None
        self.error = None
        self.dropped = 0

    def start(self):
        if self.running:
            return
        self.running = True
        self.error = None
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False

    def _put(self, packet):
        try:
            self.packet_queue.put_nowait(packet)
        except queue.Full:
            self.dropped += 1

    def _run(self):
        if self.simulated:
            self._simulate()
            return

        if not SCAPY_AVAILABLE:
            self.error = "Scapy is not installed. Run: python -m pip install scapy"
            self.running = False
            return

        try:
            sniff(
                iface=self.interface,
                prn=self._handle_scapy_packet,
                store=False,
                filter="ip",
                stop_filter=lambda _: not self.running
            )
        except Exception as exc:
            self.error = f"Capture error: {exc}"
            self.running = False

    def _handle_scapy_packet(self, pkt):
        if not self.running:
            return

        if IP in pkt:
            ip = pkt[IP]
            src_ip, dst_ip = ip.src, ip.dst
        elif IPv6 in pkt:
            ip = pkt[IPv6]
            src_ip, dst_ip = ip.src, ip.dst
        else:
            return

        src_port = 0
        dst_port = 0
        protocol = "IP"
        syn = False
        tls = ""

        if TCP in pkt:
            tcp = pkt[TCP]
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            protocol = "TCP"
            flags = int(tcp.flags)
            syn = (flags & 0x12) == 0x02                  # SYN without ACK
            if dst_port == 443 and Raw in pkt:            # possible TLS ClientHello
                name = parse_sni(bytes(pkt[Raw]))
                if name is not None:
                    tls = "sni" if name else "nosni"
        elif UDP in pkt:
            src_port = int(pkt[UDP].sport)
            dst_port = int(pkt[UDP].dport)
            protocol = "UDP"
        elif ICMP in pkt:
            protocol = "ICMP"

        self._put(Packet(
            src_ip, dst_ip, src_port, dst_port, protocol, len(pkt), syn, tls
        ))

    def _simulate(self):
        devices = ["10.42.0.25", "10.42.0.26", "10.42.0.27", SIM_ATTACKER]
        pool = [f"142.250.{random.randint(1, 250)}.{random.randint(1, 250)}"
                for _ in range(40)]
        common = [("142.250.183.14", 443, "TCP"), ("1.1.1.1", 443, "TCP"),
                  ("8.8.8.8", 53, "UDP"), ("116.119.74.160", 443, "UDP")]
        t0 = time.monotonic()
        last_beacon = 0.0
        while self.running:
            now = time.monotonic() - t0
            src = random.choice(devices)

            # Normal browsing-like traffic: mostly download, some new sites.
            if random.random() < 0.15:
                dst, dport, proto = random.choice(pool), 443, "TCP"
                self._put(Packet(src, dst, random.randint(40000, 60000), dport,
                                 proto, 74, syn=True))
                self._put(Packet(src, dst, random.randint(40000, 60000), dport,
                                 proto, 300, tls="sni"))
            else:
                dst, dport, proto = random.choice(common)
                self._put(Packet(src, dst, random.randint(40000, 60000), dport,
                                 proto, random.randint(60, 400)))
            self._put(Packet(dst, src, dport, random.randint(40000, 60000), proto,
                             random.randint(500, 1400)))

            # Simulated compromise on one device (only with the attack source).
            if self.sim_attack and now > SIM_ATTACK_START:
                if now - last_beacon >= 5.0:                     # regular beacon
                    last_beacon = now
                    self._put(Packet(SIM_ATTACKER, SIM_C2, 50000, 443, "TCP", 74, syn=True))
                    self._put(Packet(SIM_ATTACKER, SIM_C2, 50000, 443, "TCP", 200, tls="nosni"))
                if now > SIM_ATTACK_START + 90:                  # exfiltration burst
                    for _ in range(30):
                        self._put(Packet(SIM_ATTACKER, SIM_C2, 50000, 443, "TCP", 1400))
            time.sleep(0.08)


