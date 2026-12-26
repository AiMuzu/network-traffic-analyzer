"""Optional Scapy adapter. No raw payloads are returned or persisted."""
from .core import Packet

def decode(pkt):
    from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, DNS
    from scapy.layers.inet6 import _ICMPv6
    from scapy.layers.http import HTTPRequest, HTTPResponse
    ts, size = float(pkt.time), len(pkt)
    if ARP in pkt:
        arp = pkt[ARP]
        return Packet(ts, arp.psrc, arp.pdst, "ARP", size=size, arp_mac=arp.hwsrc)
    if IP in pkt:
        ip = pkt[IP]
        # Don't interpret noninitial IPv4 fragments as transports.
        fragment = bool(ip.frag)
    elif IPv6 in pkt:
        ip = pkt[IPv6]
        fragment = False
    else:
        return Packet(ts, size=size)
    from scapy.layers.inet6 import IPv6ExtHdrFragment, IPv6ExtHdrHopByHop, IPv6ExtHdrRouting, IPv6ExtHdrDestOpt
    transport = ip.payload
    while isinstance(transport, (IPv6ExtHdrFragment, IPv6ExtHdrHopByHop, IPv6ExtHdrRouting, IPv6ExtHdrDestOpt)):
        if isinstance(transport, IPv6ExtHdrFragment) and transport.offset:
            fragment = True
        transport = transport.payload
    if fragment:
        return Packet(ts, ip.src, ip.dst, size=size)
    if isinstance(transport, (TCP, UDP)):
        protocol = "TCP" if isinstance(transport, TCP) else "UDP"
        flags = int(transport.flags) if protocol == "TCP" else 0
        app, rcode = "", None
        if DNS in transport:
            dns = transport[DNS]
            app = "DNS response" if dns.qr else "DNS query"
            rcode = int(dns.rcode) if dns.qr else None
        elif HTTPRequest in transport:
            app = "HTTP request"
        elif HTTPResponse in transport:
            app = "HTTP response"
        return Packet(ts, ip.src, ip.dst, protocol, int(transport.sport),
                      int(transport.dport), size, flags, app, rcode)
    protocol = "ICMP" if isinstance(transport, ICMP) else "ICMPv6" if isinstance(transport, _ICMPv6) else "OTHER"
    return Packet(ts, ip.src, ip.dst, protocol, size=size)

def run_capture(*, callback, iface=None, read=None, count=10000, timeout=60):
    from scapy.all import sniff, PcapReader, TCP
    from scapy.layers.http import HTTP
    from scapy.packet import bind_layers
    bind_layers(TCP, HTTP, sport=8000)
    bind_layers(TCP, HTTP, dport=8000)
    if read is not None:
        with PcapReader(str(read)) as reader:
            for index, packet in enumerate(reader):
                if index >= count:
                    break
                callback(decode(packet))
    else:
        # Scapy can catch callback exceptions; propagate via stop_filter.
        failure = []
        def on_packet(packet):
            try:
                callback(decode(packet))
            except Exception as error:
                failure.append(error)
        sniff(iface=iface, promisc=False, store=False, prn=on_packet, count=count,
              timeout=timeout, stop_filter=lambda _: bool(failure), chainCC=True)
        if failure:
            raise failure[0]
