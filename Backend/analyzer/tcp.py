
from scapy.all import TCP


def analyze_tcp(packet):

    # Check if the packet contains a TCP layer
    if not packet.haslayer(TCP):
        return None

    # Access the TCP layer
    tcp = packet[TCP]

    # Extract TCP information
    tcp_info = {
        "source_port": tcp.sport,
        "destination_port": tcp.dport,
        "sequence_number": tcp.seq,
        "acknowledgment_number": tcp.ack,
        "flags": str(tcp.flags),
        "window_size": tcp.window,
        "checksum": tcp.chksum
    }

    return tcp_info
