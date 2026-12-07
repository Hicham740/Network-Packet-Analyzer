
from analyzer.ethernet import analyze_ethernet
from analyzer.ip import analyze_ip
from analyzer.tcp import analyze_tcp
from analyzer.udp import analyze_udp
from analyzer.icmp import analyze_icmp
from analyzer.dns import analyze_dns


def dissect_packet(packet):
    packet_info = {}

    # Analyze Ethernet layer
    ethernet_info = analyze_ethernet(packet)
    if ethernet_info:
        packet_info["ethernet"] = ethernet_info

   
    # Analyze IP layer
    ip_info = analyze_ip(packet)
    if ip_info:
        packet_info["ip"] = ip_info

    # Analyze transport layer
    tcp_info = analyze_tcp(packet)
    if tcp_info:
        packet_info["tcp"] = tcp_info

    udp_info = analyze_udp(packet)
    if udp_info:
        packet_info["udp"] = udp_info

    # Analyze ICMP layer
    icmp_info = analyze_icmp(packet)
    if icmp_info:
        packet_info["icmp"] = icmp_info

    # Analyze DNS layer
    dns_info = analyze_dns(packet)
    if dns_info:
        packet_info["dns"] = dns_info

    return packet_info
