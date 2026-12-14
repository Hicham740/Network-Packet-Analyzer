
from scapy.all import Ether, IP, TCP, UDP, ICMP, DNS, DNSQR

from analyzer.dissection import dissect_packet


# Test 1: TCP packet
tcp_packet = (
    Ether() /
    IP(src="192.168.1.10", dst="8.8.8.8") /
    TCP(sport=5000, dport=443, flags="S")
)

# Test 2: UDP packet
udp_packet = (
    Ether() /
    IP(src="192.168.1.10", dst="8.8.8.8") /
    UDP(sport=5001, dport=53)
)

# Test 3: ICMP packet
icmp_packet = (
    Ether() /
    IP(src="192.168.1.10", dst="8.8.8.8") /
    ICMP(type=8)
)

# Test 4: DNS query
dns_packet = (
    Ether() /
    IP(src="192.168.1.10", dst="8.8.8.8") /
    UDP(sport=5002, dport=53) /
    DNS(rd=1, qd=DNSQR(qname="example.com"))
)


# Run tests
test_packets = [
    ("TCP", tcp_packet),
    ("UDP", udp_packet),
    ("ICMP", icmp_packet),
    ("DNS", dns_packet)
]

for name, packet in test_packets:
    print(f"\n{'=' * 40}")
    print(f"Testing {name} packet")
    print("=" * 40)

    result = dissect_packet(packet)

    print(result)
