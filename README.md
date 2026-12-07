# Network Packet Analyzer

## Description

Network Packet Analyzer is a Python-based tool that captures and analyzes network traffic in real time. It allows users to inspect packets, identify common network protocols, view traffic statistics, filter packets, and save captured traffic for later analysis.

The project uses **Scapy** to capture and analyze network packets.

## Features

- **Packet Capture:** Capture network packets in real time.
- **Packet Analysis:** Extract information from Ethernet, IP, TCP, UDP, ICMP, and DNS packets.
- **Traffic Statistics:** Display the total number of packets, total data size, and protocol distribution.
- **Packet Filtering:** Filter captured packets by protocol, such as TCP, UDP, ICMP, DNS, and ARP.
- **PCAP Export:** Save captured packets in PCAP format for later analysis using tools like Wireshark.

## Technologies

- Python
- Scapy
- Wireshark (optional, for viewing exported PCAP files)

## Installation

1. Clone the repository:

   ```bash
   git clone <repository-url>
   ```

2. Open the project directory:

   ```bash
   cd Network_Packet_Analyzer
   ```

3. Create a virtual environment:

   ```bash
   python3 -m venv venv
   ```

4. Activate the virtual environment:

   ```bash
   source venv/bin/activate
   ```

5. Install Scapy:

   ```bash
   pip install scapy
   ```

## Usage

Run the analyzer with administrator privileges:

```bash
sudo ./venv/bin/python main.py
```

You will be asked to:

1. Enter the network interface you want to monitor (for example, `eth0` or `wlan0`).
2. Choose a protocol filter (`ALL`, `TCP`, `UDP`, `ICMP`, `ARP`, `IP`, or `DNS`).
3. Choose whether you want to save the captured packets.

The analyzer will then capture up to 10 packets, display their information, and show the final traffic statistics.

If you choose to save the traffic, the captured packets will be exported to the `captures/` directory in PCAP format.

## Project Structure

```text
Network_Packet_Analyzer/
│
├── analyzer/       # Packet analysis, filtering, display and export
├── capture/        # Packet capture functionality
├── statistics/     # Traffic statistics
├── captures/       # Saved PCAP files
├── main.py         # Main application
├── README.md
└── .gitignore
```

## Disclaimer

This tool is intended for educational purposes and authorized network analysis only. Use it only on networks you own or have permission to monitor.