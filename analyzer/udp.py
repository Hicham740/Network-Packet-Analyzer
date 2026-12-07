
from scapy.all import UDP


def analyze_udp(packet):

    # Check if the packet contains a UDP layer
    if not packet.haslayer(UDP):
        return None

    # Access the UDP layer
    udp = packet[UDP]

    # Extract UDP information
    udp_info = {
        "source_port": udp.sport,
        "destination_port": udp.dport,
        "length": udp.len,
        "checksum": udp.chksum
    }

    return udp_info
