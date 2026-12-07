import os 
from datetime import datetime
from scapy.utils import wrpcap 

def save_packets(packets):

    if not packets:
        print("[!] No packets to export.")
        return
    
    os.makedirs("captures", exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"captures/capture_{timestamp}.pcap"

    wrpcap(filename,packets)

    print(f"\n[+] Packets saved successfully: {filename}")
