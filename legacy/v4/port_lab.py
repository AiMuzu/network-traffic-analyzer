from scapy.all import Ether, IP, TCP, UDP, ARP, wrpcap

packets = []

# Synthetic TCP packets
for port in [22, 23, 80, 443, 445, 3389]:

    packet = (
        Ether()
        / IP(src="192.0.2.10", dst="192.0.2.20")
        / TCP(sport=53000, dport=port, flags="S")
    )

    packets.append(packet)

# Synthetic UDP packet
packets.append(
    Ether()
    / IP(src="192.0.2.10", dst="192.0.2.20")
    / UDP(sport=53000, dport=161)
)

# Synthetic ARP request
packets.append(
    Ether(dst="ff:ff:ff:ff:ff:ff")
    / ARP(
        op=1,
        psrc="192.0.2.10",
        pdst="192.0.2.20"
    )
)

wrpcap("captures/port_lab.pcap", packets)

print("Synthetic training capture created.")
print(f"Total packets: {len(packets)}")
