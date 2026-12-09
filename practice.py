from scapy.all import sniff

print("Capturing 4 ICMP packets...")

packets = sniff(
    iface="lo",
    filter="icmp",
    count=4,
    timeout=20
)

for packet in packets:
    print(packet.summary())

print("Capture completed.")
