from scapy.all import DNS, IP, ARP, ICMP, TCP, UDP


def filter_packet(packet, protocol):

    protocol = protocol.upper()

    if protocol == "ALL":
        return True

    elif protocol == "TCP":
        return packet.haslayer(TCP)

    elif protocol == "UDP":
        return packet.haslayer(UDP)

    elif protocol == "ICMP":
        return packet.haslayer(ICMP)

    elif protocol == "ARP":
        return packet.haslayer(ARP)

    elif protocol == "IP":
        return packet.haslayer(IP)

    elif protocol == "DNS":
        return packet.haslayer(DNS)

    else:
        return False