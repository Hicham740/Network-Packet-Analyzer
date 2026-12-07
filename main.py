
from capture.sniffer import start_capture
from analyzer.dissection import dissect_packet
from analyzer.display import display_packet
from statistics.traffic_stats import TrafficStatistics
from analyzer.filter import filter_packet


packet_count = 0

# Create statistics object
statistics = TrafficStatistics()

# Selected protocol
selected_protocol = "ALL"


def handle_packet(packet):
    global packet_count

     # Check whether the packet matches our filter
    if not filter_packet(packet, selected_protocol):
        return


    packet_count += 1

    # Update traffic statistics
    statistics.update(packet)

    # Analyze the captured packet
    packet_info = dissect_packet(packet)

    # Display the extracted information
    display_packet(packet_count, packet_info)


if __name__ == "__main__":

    print("=" * 50)
    print("       NETWORK PACKET ANALYZER")
    print("=" * 50)

    interface = input("\nEnter network interface: ")

    selected_protocol = input("\n Choose protocol (ALL/TCP/UDP/ICMP/DNS): ").strip().upper()

    # Validate the selected protocol
    available_protocols = ["ALL", "TCP", "UDP", "ICMP", "ARP", "IP", "DNS"]

    if selected_protocol not in available_protocols:
        print("[!] Invalid protocol. Using ALL instead.")
        selected_protocol = "ALL"


    start_capture(
        interface=interface,
        packet_handler=handle_packet,
        count=10
    )


  # Display final statistics
    statistics.display()