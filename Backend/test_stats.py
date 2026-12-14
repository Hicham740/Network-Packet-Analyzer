
from scapy.all import IP, TCP, UDP, ICMP
from statistics.traffic_stats import TrafficStatistics

# Create our statistics object
stats = TrafficStatistics()

# Create some sample packets
packet1 = IP() / TCP()
packet2 = IP() / UDP()
packet3 = IP() / TCP()
packet4 = IP() / ICMP()

# Send packets to the statistics manager
stats.update(packet1)
stats.update(packet2)
stats.update(packet3)
stats.update(packet4)

# Display the results
stats.display()
