from scapy.all import IP, UDP, DNS, DNSQR, DNSRR, wrpcap

query = (
    IP(src="192.0.2.10", dst="192.0.2.53")
    / UDP(sport=53000, dport=53)
    / DNS(id=1, rd=1, qd=DNSQR(qname="lab.test"))
)

reply = (
    IP(src="192.0.2.53", dst="192.0.2.10")
    / UDP(sport=53, dport=53000)
    / DNS(
        id=1,
        qr=1,
        qd=DNSQR(qname="lab.test"),
        an=DNSRR(rrname="lab.test", rdata="192.0.2.20")
    )
)

wrpcap("captures/dns_lab.pcap", [query, reply])
print("DNS capture file created.")
