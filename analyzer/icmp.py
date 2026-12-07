
from scapy.all import ICMP


def analyze_icmp(packet):

    # Check if the packet contains an ICMP layer
    if not packet.haslayer(ICMP):
        return None

    # Access the ICMP layer
    icmp = packet[ICMP]

    # Extract ICMP information
    icmp_info = {
        "type": icmp.type,
        "code": icmp.code,
        "checksum": icmp.chksum,
        "identifier": icmp.id,
        "sequence": icmp.seq
    }

    return icmp_info

