from scapy.all import sniff 

def handle_packet(packet):
    print(packet.summary())

def start_capture(interface):
    print(f"[*] starting capture on {interface}...")

    sniff(
        iface=interface,
        prn= handle_packet,
        count=10,
        store=False

    )

    print("[*] capture completed")