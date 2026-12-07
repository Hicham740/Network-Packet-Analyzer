
from scapy.all import sniff


def start_capture(interface, packet_handler, count=10):
    print(f"\n[*] Starting capture on {interface}...")
    print("[*] Waiting for packets...\n")

    sniff(
        iface=interface,
        prn=packet_handler,
        count=count,
        store=False
    )

    print("\n[*] Capture completed.")
