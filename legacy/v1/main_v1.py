#!/usr/bin/env python3

import argparse
from datetime import datetime
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP
from scapy.error import Scapy_Exception


# Project banner
def banner():
    print("=" * 65)
    print("       NETWORK TRAFFIC ANALYZER v1.0")
    print("       Cybersecurity Project 01")
    print("=" * 65)


# Analyze individual packets
def process_packet(packet):

    # Extract IP addresses
    if packet.haslayer(IP):
        ip = packet[IP]

    elif packet.haslayer(IPv6):
        ip = packet[IPv6]

    else:
        return

    source_ip = ip.src
    destination_ip = ip.dst

    # Default values
    protocol = "OTHER"
    source_port = "-"
    destination_port = "-"

    transport = ip.payload

    # Identify TCP packets
    if isinstance(transport, TCP):
        protocol = "TCP"
        source_port = transport.sport
        destination_port = transport.dport

    # Identify UDP packets
    elif isinstance(transport, UDP):
        protocol = "UDP"
        source_port = transport.sport
        destination_port = transport.dport

    # Identify ICMP packets
    elif isinstance(transport, ICMP):
        protocol = "ICMP"

    # Identify basic ICMPv6 packets
    elif isinstance(ip, IPv6) and ip.nh == 58:
        protocol = "ICMPv6"

    # Extract packet size
    packet_size = len(packet)

    # Extract packet timestamp
    timestamp = datetime.fromtimestamp(
        float(packet.time)
    ).strftime("%H:%M:%S")

    # Display packet information
    print(
        f"[{timestamp}] "
        f"{protocol:<7} | "
        f"{source_ip}:{source_port} -> "
        f"{destination_ip}:{destination_port} | "
        f"{packet_size} bytes"
    )


# Main function
def main():

    parser = argparse.ArgumentParser(
        description="Basic Network Traffic Analyzer"
    )

    mode = parser.add_mutually_exclusive_group()

    mode.add_argument(
        "--iface",
        default="lo",
        help="Network interface to capture"
    )

    mode.add_argument(
        "--read",
        help="Read a PCAP or PCAPNG file"
    )

    parser.add_argument(
        "--count",
        type=int,
        default=20,
        help="Maximum number of packets"
    )

    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="Live capture duration in seconds"
    )

    args = parser.parse_args()

    if args.count <= 0 or args.timeout <= 0:
        parser.error("Count and timeout must be positive")

    banner()

    try:

        # Offline packet analysis
        if args.read:
            print(f"[+] Reading file: {args.read}")

            sniff(
                offline=args.read,
                prn=process_packet,
                count=args.count,
                store=False
            )

        # Live packet capture
        else:
            print(f"[+] Interface: {args.iface}")
            print("[+] Starting packet capture...")
            print("[+] Press Ctrl+C to stop.\n")

            sniff(
                iface=args.iface,
                prn=process_packet,
                count=args.count,
                timeout=args.timeout,
                store=False
            )

    except KeyboardInterrupt:
        print("\n[!] Capture interrupted.")

    except PermissionError:
        print("[!] Permission denied.")
        print("[!] Check packet capture permissions.")

    except (OSError, Scapy_Exception) as error:
        print(f"[!] Error: {error}")

    finally:
        print("\n[+] Capture session ended.")


# Program entry point
if __name__ == "__main__":
    main()
