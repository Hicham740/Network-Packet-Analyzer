# Network Packet Analyzer

A simple Python-based network packet analyzer built with [Scapy](https://scapy.net/).
It captures live traffic and dissects each packet layer by layer — Ethernet, IP,
TCP, UDP, ICMP, and DNS — into plain Python dictionaries that are easy to inspect,
log, or export.

---

## Features

### Implemented

- **Live capture** on a chosen network interface (`capture/sniffer.py`).
- **Layer-by-layer dissection** into a single nested dictionary (`analyzer/dissection.py`).
- **Protocol analyzers:**
  - Ethernet — source/destination MAC, EtherType
  - IPv4 — source/destination IP, version, TTL, protocol, header/total length
  - TCP — ports, sequence/ack numbers, flags, window size, checksum
  - UDP — ports, length, checksum
  - ICMP — type, code, checksum, identifier, sequence
  - DNS — query vs. response, transaction ID, questions and answers
- **Sample packet tests** that run without root or a live interface (`test_analyser.py`).

### In progress / planned

- `statistics/traffic_stats.py` — aggregate traffic statistics *(currently an empty stub)*.
- `utils/exporter.py` — export results to CSV/JSON *(currently an empty stub)*.



---

## Requirements

- Python 3.8+ (developed on Python 3.14)
- [Scapy](https://scapy.net/) for packet capture and parsing
- Root/administrator privileges for **live capture** (raw sockets are required)

`requirements.txt` currently lists no dependencies, so install Scapy directly:

```bash
pip install scapy
```

---

## Installation

```bash
# 1. Clone the repository
git clone <your-repo-url>
cd Network_Packet_Analyzer

# 2. Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate        # Linux / macOS
# venv\Scripts\activate         # Windows

# 3. Install dependencies
pip install scapy
```

---

## Usage

### 1. Live capture

```bash
sudo ./venv/bin/python main.py
```

You will be prompted for a network interface:

```
enter the network interface :eth0
[*] starting capture on eth0...
```

The sniffer captures **10 packets**, printing a one-line summary of each:

```
Ether / IP / TCP 192.168.1.10:5000 > 8.8.8.8:https S
[*] capture completed
```

> On Linux, find interface names with `ip link` or `ifconfig`.
> Live capture needs `sudo`; running as a normal user will fail with a
> permission error on the raw socket.

### 2. Dissection demo (no root required)

`test_analyser.py` builds sample TCP, UDP, ICMP, and DNS packets in memory and
runs them through the dissector:

```bash
./venv/bin/python test_analyser.py
```

Expected output (abridged):

```
========================================
Testing DNS packet
========================================
{
  'ethernet': {'source_mac': '...', 'destination_mac': '...', 'ether_type': 2048},
  'ip': {'source_ip': '192.168.1.10', 'destination_ip': '8.8.8.8', ...},
  'udp': {'source_port': 5002, 'destination_port': 53, ...},
  'dns': {
    'type': 'Query',
    'transaction_id': 0,
    'questions': [{'domain': 'example.com', 'record_type': 1}],
    'answers': []
  }
}
```

> Some fields (e.g. `udp.length`, `ip.total_length`, `ip.header_length`) are
> `None` for packets built in memory but never serialized — Scapy fills them in
> during actual send/receive. This is expected.

---

## Dissection Output Schema

`dissect_packet(packet)` returns a dictionary containing only the layers present
in the packet. Each layer's analyzer returns `None` when its protocol is absent,
and that key is omitted.

| Layer | Keys |
|-------|------|
| `ethernet` | `source_mac`, `destination_mac`, `ether_type` |
| `ip` | `source_ip`, `destination_ip`, `version`, `ttl`, `protocol`, `header_length`, `total_length` |
| `tcp` | `source_port`, `destination_port`, `sequence_number`, `acknowledgment_number`, `flags`, `window_size`, `checksum` |
| `udp` | `source_port`, `destination_port`, `length`, `checksum` |
| `icmp` | `type`, `code`, `checksum`, `identifier`, `sequence` |
| `dns` | `type` (`"Query"` / `"Response"`), `transaction_id`, `questions`, `answers` |

DNS `questions` entries contain `domain` and `record_type`; DNS `answers`
entries contain `name`, `record_type`, and `data`.

### Using the dissector directly

```python
from scapy.all import Ether, IP, TCP
from analyzer.dissection import dissect_packet

packet = Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / TCP(sport=5000, dport=443, flags="S")
print(dissect_packet(packet))
```

---

## Troubleshooting

| Problem | Cause / Fix |
|---------|-------------|
| `PermissionError` / `Operation not permitted` | Live capture needs `sudo` (raw sockets). |
| `getmacbyip failed` warning | Scapy can't resolve the next-hop MAC; harmless for dissection tests. |
| Fields show `None` | Packet was built in memory, not serialized. Normal. |
| `ModuleNotFoundError: scapy` | Activate the venv and `pip install scapy`. |
| No packets captured | Wrong interface name, or no traffic. Check with `ip link`. |

---

## Roadmap

- [x] Layer dissectors (Ethernet, IP, TCP, UDP, ICMP, DNS)
- [x] Combined `dissect_packet()` API
- [x] Sample packet test harness
- [ ] Traffic statistics (`statistics/traffic_stats.py`)
- [ ] CSV/JSON export (`utils/exporter.py`)
- [ ] Wire dissection into the live capture loop
- [ ] CLI arguments for interface / packet count / filter

---

## License

No license has been specified yet. Add one (e.g. MIT) before distributing.
