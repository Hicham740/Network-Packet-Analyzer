
from scapy.all import IP

def analyze_ip(packet):
    if not packet.haslayer(IP):
        return None

    ip = packet[IP]

    ip_info = {
        "source_ip": ip.src,
        "destination_ip": ip.dst,
        "version": ip.version,
        "ttl": ip.ttl,
        "protocol": ip.proto,
        "header_length": ip.ihl,
        "total_length": ip.len
    }

    return ip_info
