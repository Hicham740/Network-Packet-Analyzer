from scapy.all import IP, TCP, UDP, ICMP
from analyzer.filter import filter_packet

# Create sample packets
packet1 = IP() / TCP()
packet2 = IP() / UDP()
packet3 = IP() / ICMP()

# Test TCP filter
print(filter_packet(packet1, "TCP"))  # True
print(filter_packet(packet2, "TCP"))  # False

# Test UDP filter
print(filter_packet(packet2, "UDP"))  # True

# Test ALL filter
print(filter_packet(packet3, "ALL"))  # True