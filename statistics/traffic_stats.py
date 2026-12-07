
from scapy.all import IP, TCP, UDP, ICMP, ARP

class TrafficStatistics:

    def __init__(self):
        self.total_packets = 0
        self.total_bytes = 0

        self.protocols = {
            "TCP": 0,
            "UDP": 0,
            "ICMP": 0,
            "ARP": 0,
            "Other": 0
        }

    def update(self, packet):

        self.total_packets += 1
        self.total_bytes += len(packet)

        if packet.haslayer(TCP):
            self.protocols["TCP"] += 1

        elif packet.haslayer(UDP):
            self.protocols["UDP"] += 1

        elif packet.haslayer(ICMP):
            self.protocols["ICMP"] += 1

        elif packet.haslayer(ARP):
            self.protocols["ARP"] += 1

        else:
            self.protocols["Other"] += 1

    def display(self):

        print("\n" + "=" * 45)
        print("          TRAFFIC STATISTICS")
        print("=" * 45)

        print(f"Total packets: {self.total_packets}")
        print(f"Total bytes:   {self.total_bytes}")

        print("\nProtocol distribution:")

        for protocol, count in self.protocols.items():

            if self.total_packets > 0:
                percentage = (count / self.total_packets) * 100
            else:
                percentage = 0

            print(f"{protocol}: {count} packets ({percentage:.2f}%)")

        print("=" * 45)
