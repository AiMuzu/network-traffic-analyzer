#!/usr/bin/env python3

import argparse
from datetime import datetime
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP, DNS
from scapy.layers.http import HTTPRequest, HTTPResponse, HTTP
from scapy.packet import bind_layers
from scapy.error import Scapy_Exception

# Enable HTTP decoding for our local lab server
bind_layers(TCP, HTTP, sport=8000)
bind_layers(TCP, HTTP, dport=8000)

# Common TCP services
TCP_SERVICES = {
    20: "FTP-data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8000: "HTTP-alt",
    8080: "HTTP-alt"
}

# Common UDP services
UDP_SERVICES = {
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    123: "NTP",
    161: "SNMP",
    162: "SNMP-trap",
    443: "HTTPS/QUIC",
    3389: "RDP"
}

# Example ports requiring contextual review
REVIEW_PORTS = {
    "TCP": {21, 23, 445, 3389},
    "UDP": {161, 162, 3389}
}


# Classify port ranges
def port_class(port):

    if port is None:
        return "-"

    if port <= 1023:
        return "system"

    if port <= 49151:
        return "registered"

    return "dynamic/private"


# Identify possible network services
def service_hint(protocol, sport, dport):

    services = (
        TCP_SERVICES
        if protocol == "TCP"
        else UDP_SERVICES
    )

    hints = []

    for port in (dport, sport):

        if port in services:

            hint = f"{services[port]}({port})"

            if hint not in hints:
                hints.append(hint)

    return ", ".join(hints) or "Unknown"


# Format IPv4 and IPv6 endpoints
def endpoint(address, port):

    if port is None:
        return address

    return (
        f"[{address}]:{port}"
        if ":" in address
        else f"{address}:{port}"
    )


# Process individual packets
def process_packet(packet):

    timestamp = datetime.fromtimestamp(
        float(packet.time)
    ).strftime("%H:%M:%S")

    size = len(packet)

    # ARP analysis
    if ARP in packet:

        arp = packet[ARP]

        print(
            f"[{timestamp}] ARP | "
            f"{arp.psrc} -> {arp.pdst} | "
            f"op={arp.op} | {size} bytes"
        )

        return

    # IP address extraction
    if IP in packet:
        ip = packet[IP]

    elif IPv6 in packet:
        ip = packet[IPv6]

    else:
        return

    # Default packet values
    protocol = "OTHER"
    flags = "-"
    app = "Not decoded"

    sport = dport = None

    transport = ip.payload

    # TCP analysis
    if isinstance(transport, TCP):

        protocol = "TCP"

        sport = transport.sport
        dport = transport.dport

        flags = (
            f"{transport.flags} "
            f"(0x{int(transport.flags):02X})"
        )

    # UDP analysis
    elif isinstance(transport, UDP):

        protocol = "UDP"

        sport = transport.sport
        dport = transport.dport

    # ICMP analysis
    elif isinstance(transport, ICMP):

        protocol = "ICMP"

    # Basic ICMPv6 analysis
    elif isinstance(ip, IPv6) and ip.nh == 58:

        protocol = "ICMPv6"

    service = "-"
    review = "-"

    # TCP and UDP service identification
    if protocol in ("TCP", "UDP"):

        service = service_hint(
            protocol, sport, dport
        )

        matched = sorted(
            {sport, dport} & REVIEW_PORTS[protocol]
        )

        if matched:

            review = (
                "REVIEW PORT "
                + ",".join(map(str, matched))
            )

        # Application protocol recognition
        if DNS in transport:

            app = (
                "DNS response"
                if transport[DNS].qr
                else "DNS query"
            )

        elif HTTPRequest in transport:

            app = "HTTP request"

        elif HTTPResponse in transport:

            app = "HTTP response"

    # Display network metadata
    print(
        f"[{timestamp}] {protocol} | "
        f"{endpoint(ip.src, sport)} -> "
        f"{endpoint(ip.dst, dport)} | "
        f"{size} bytes | flags={flags}"
    )

    print(
        f"  service_hint={service} | "
        f"app={app} | review={review}"
    )

    if sport is not None:

        print(
            f"  port_classes={port_class(sport)} "
            f"-> {port_class(dport)}"
        )


# Main program
def main():

    parser = argparse.ArgumentParser(
        description="Network Traffic Analyzer v2.0"
    )

    mode = parser.add_mutually_exclusive_group()

    mode.add_argument(
        "--iface",
        default="lo",
        help="Authorized live interface"
    )

    mode.add_argument(
        "--read",
        help="Read a PCAP/PCAPNG file"
    )

    parser.add_argument(
        "--count", type=int, default=20
    )

    parser.add_argument(
        "--timeout", type=int, default=30
    )

    args = parser.parse_args()

    if args.count <= 0 or args.timeout <= 0:

        parser.error(
            "Count and timeout must be positive"
        )

    print("=== NETWORK TRAFFIC ANALYZER v2.0 ===")

    try:

        if args.read:

            sniff(
                offline=args.read,
                prn=process_packet,
                count=args.count,
                store=False
            )

        else:

            sniff(
                iface=args.iface,
                prn=process_packet,
                count=args.count,
                timeout=args.timeout,
                store=False
            )

    except KeyboardInterrupt:

        print("\nCapture interrupted.")

    except (OSError, Scapy_Exception) as error:

        print(f"Capture error: {error}")
        return 1

    finally:

        print("Capture session ended.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
