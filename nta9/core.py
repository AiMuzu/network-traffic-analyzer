"""Capture-independent packet metadata and bounded rolling-window detection."""
from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import math

PACKET_FIELDS = ("timestamp_utc", "src", "dst", "protocol", "sport", "dport",
                 "size", "flags", "application", "dns_rcode", "service_hint", "source_port_class",
                 "destination_port_class", "review_ports")
REVIEW_PORTS = {"TCP": {21, 23, 80, 110, 143, 445, 3389}, "UDP": {161, 162, 3389}}
TCP_SERVICES = {20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
                53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
                445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
                8000: "HTTP-alt", 8080: "HTTP-alt"}
UDP_SERVICES = {53: "DNS", 67: "DHCP", 68: "DHCP", 123: "NTP", 161: "SNMP",
                162: "SNMP-trap", 443: "HTTPS/QUIC", 3389: "RDP"}

def port_class(port):
    if port is None:
        return ""
    return "system" if port <= 1023 else "registered" if port <= 49151 else "dynamic/private"

SEVERITY = {"PORT_SCAN": "high", "EXCESS_SYN": "medium", "HIGH_RATE": "medium",
            "HOST_FANOUT": "medium", "DNS_NXDOMAIN_SPIKE": "medium",
            "REVIEW_PORT": "low", "ARP_MAPPING_CHANGE": "medium"}


@dataclass(frozen=True)
class Packet:
    ts: float
    src: str = ""
    dst: str = ""
    protocol: str = "OTHER"
    sport: int | None = None
    dport: int | None = None
    size: int = 0
    flags: int = 0
    application: str = ""
    dns_rcode: int | None = None
    arp_mac: str = ""

    def __post_init__(self):
        if not math.isfinite(self.ts):
            raise ValueError("invalid timestamp")
        # Validate before any state or report changes.
        datetime.fromtimestamp(self.ts, timezone.utc)
        if self.size < 0:
            raise ValueError("negative packet size")
        for port in (self.sport, self.dport):
            if port is not None and not 0 <= port <= 65535:
                raise ValueError("invalid port")
        for address in (self.src, self.dst):
            if address:
                ipaddress.ip_address(address)
        if self.protocol not in {"TCP", "UDP", "ICMP", "ICMPv6", "ARP", "OTHER"}:
            raise ValueError("unknown protocol")
        if self.application not in {"", "DNS query", "DNS response", "HTTP request", "HTTP response"}:
            raise ValueError("unknown application")

    @property
    def utc(self):
        return datetime.fromtimestamp(self.ts, timezone.utc).isoformat()

    def row(self):
        services = {"TCP": TCP_SERVICES, "UDP": UDP_SERVICES}.get(self.protocol, {})
        hints = ", ".join(dict.fromkeys(f"{services[port]}({port})"
                        for port in (self.dport, self.sport) if port in services))
        review = ",".join(str(port) for port in sorted(
            {self.sport, self.dport} & REVIEW_PORTS.get(self.protocol, set())))
        return (self.utc, self.src, self.dst, self.protocol, self.sport, self.dport,
                self.size, self.flags, self.application, self.dns_rcode, hints,
                port_class(self.sport), port_class(self.dport), review)


@dataclass(frozen=True)
class Config:
    window: int = 10
    packets: int = 100
    syns: int = 20
    ports: int = 10
    hosts: int = 15
    nxdomain: int = 8
    cooldown: int = 30
    max_keys: int = 4096

    def __post_init__(self):
        for value in vars(self).values():
            if type(value) is not int or value <= 0 or value > 100000:
                raise ValueError("thresholds must be integers in 1..100000")
        # Prevent extreme combinations from multiplying bounded queues into an excessive allocation.
        if self.max_keys * (self.packets + self.syns + self.ports + self.hosts + self.nxdomain) > 5_000_000:
            raise ValueError("combined detector state budget exceeds 5,000,000 entries")


@dataclass(frozen=True)
class Alert:
    timestamp_utc: str
    rule: str
    severity: str
    src: str
    dst: str
    detail: str

    def row(self):
        return (self.timestamp_utc, self.rule, self.severity, self.src, self.dst, self.detail)


class Detector:
    """Timestamp-based heuristics; alerts are leads, not proof of compromise.

    LRU caps each state table. Queues store at most their detection threshold,
    and distinct-item maps hold at most their threshold most recent items.
    Out-of-order packet timestamps are clamped to the monotonic event clock.
    """
    def __init__(self, config=Config()):
        self.cfg = config
        self.clock = None
        self.tables = {name: OrderedDict() for name in
                       ("rate", "syn", "ports", "hosts", "dns", "arp", "cooldown")}
        self.evictions = 0

    def _get(self, table, key, default):
        data = self.tables[table]
        if key in data:
            data.move_to_end(key)
        else:
            if len(data) >= self.cfg.max_keys:
                data.popitem(last=False)
                self.evictions += 1
            data[key] = default()
        return data[key]

    def _count(self, name, key, t, limit):
        q = self._get(name, key, lambda: deque(maxlen=limit))
        while q and q[0] <= t - self.cfg.window:
            q.popleft()
        q.append(t)
        return len(q) >= limit

    def _distinct(self, name, key, item, t, limit):
        seen = self._get(name, key, OrderedDict)
        while seen and next(iter(seen.values())) <= t - self.cfg.window:
            seen.popitem(last=False)
        seen[item] = t
        seen.move_to_end(item)
        if len(seen) > limit:
            seen.popitem(last=False)
        return len(seen) >= limit

    def observe(self, p):
        t = p.ts if self.clock is None else max(self.clock, p.ts)
        self.clock = t
        result = []

        def emit(rule, key, detail):
            identity = (rule, key)
            previous = self._get("cooldown", identity, lambda: float("-inf"))
            if t - previous >= self.cfg.cooldown:
                self.tables["cooldown"][identity] = t
                result.append(Alert(p.utc, rule, SEVERITY[rule], p.src, p.dst, detail))

        if p.protocol == "ARP" and p.src and p.arp_mac:
            previous = self._get("arp", p.src, lambda: None)
            if previous and previous != p.arp_mac:
                emit("ARP_MAPPING_CHANGE", p.src, "Observed a changed ARP sender mapping; verify legitimate changes.")
            self.tables["arp"][p.src] = p.arp_mac
            return result
        if not p.src or not p.dst or p.protocol == "ARP":
            return result
        window = self.cfg.window
        if self._count("rate", p.src, t, self.cfg.packets):
            emit("HIGH_RATE", p.src, f"At least {self.cfg.packets} packets in {window}s.")
        if p.protocol == "TCP" and p.flags & 0x12 == 0x02:
            if self._count("syn", p.src, t, self.cfg.syns):
                emit("EXCESS_SYN", p.src, f"At least {self.cfg.syns} initial SYN packets in {window}s.")
            if p.dport is not None and self._distinct("ports", (p.src, p.dst), p.dport, t, self.cfg.ports):
                emit("PORT_SCAN", (p.src, p.dst), f"At least {self.cfg.ports} distinct destination TCP ports in {window}s.")
            if self._distinct("hosts", p.src, p.dst, t, self.cfg.hosts):
                emit("HOST_FANOUT", p.src, f"At least {self.cfg.hosts} distinct TCP SYN destinations in {window}s.")
        if p.application == "DNS response" and p.dns_rcode == 3:
            if self._count("dns", p.dst, t, self.cfg.nxdomain):
                emit("DNS_NXDOMAIN_SPIKE", p.dst, f"At least {self.cfg.nxdomain} NXDOMAIN replies to client in {window}s.")
        if p.dport in REVIEW_PORTS.get(p.protocol, set()):
            emit("REVIEW_PORT", (p.src, p.dst, p.protocol, p.dport),
                 f"Destination port {p.dport} merits policy review; port alone does not prove an application or threat.")
        return result


def demo_packets():
    """Synthetic documentation-range IP addresses; no network packets are sent."""
    for i in range(12):
        yield Packet(1700000000 + i * 0.1, "192.0.2.10", "192.0.2.20",
                     "TCP", 50000 + i, 1000 + i, 60, 2)
    yield Packet(1700000002, "192.0.2.11", "192.0.2.20", "TCP", 50100, 80, 64, 2)
    for i in range(9):
        yield Packet(1700000003 + i * 0.1, "192.0.2.53", "192.0.2.11",
                     "UDP", 53, 50200, 80, application="DNS response", dns_rcode=3)
    yield Packet(1700000004, "2001:db8::1", "2001:db8::2", "ICMPv6", size=78)
    yield Packet(1700000005, "192.0.2.20", "192.0.2.11", "ARP", size=42,
                 arp_mac="02:00:00:00:00:01")
    yield Packet(1700000006, "192.0.2.20", "192.0.2.11", "ARP", size=42,
                 arp_mac="02:00:00:00:00:02")
