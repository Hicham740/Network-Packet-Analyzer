
from scapy.all import Ether


def analyze_ethernet(packet):

    # Check if the packet contains an Ethernet layer
    if not packet.haslayer(Ether):
        return None

    # Access the Ethernet layer
    ethernet = packet[Ether]

    # Extract Ethernet information
    ethernet_info = {
        "source_mac": ethernet.src,
        "destination_mac": ethernet.dst,
        "ether_type": ethernet.type
    }

    return ethernet_info
