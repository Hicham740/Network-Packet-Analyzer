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
- FastAPI
- Uvicorn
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

3. Create a virtual environment for the backend:

   ```bash
   python3 -m venv Backend/venv
   ```

4. Activate the virtual environment:

   ```bash
   source Backend/venv/bin/activate
   ```

5. Install the dependencies (Scapy, FastAPI and Uvicorn):

   ```bash
   python -m pip install -r Backend/requirements.txt
   ```

   If you only need the command-line analyzer, `python -m pip install scapy`
   is enough. Using `python -m pip` also works when a virtual environment's
   `pip` launcher has a stale shebang.

## Usage

### Command-line analyzer

The original CLI entrypoint is `Backend/main.py`. Run it from the `Backend/`
directory with administrator privileges:

```bash
cd Backend
sudo ./venv/bin/python main.py
```

You will be asked to:

1. Enter the network interface you want to monitor (for example, `eth0` or `wlan0`).
2. Choose a protocol filter (`ALL`, `TCP`, `UDP`, `ICMP`, `ARP`, `IP`, or `DNS`).
3. Choose whether you want to save the captured packets.

The analyzer will then capture up to 10 packets, display their information, and show the final traffic statistics.

If you choose to save the traffic, the captured packets will be exported to the `captures/` directory in PCAP format.

### FastAPI backend

The FastAPI layer exposes the existing Scapy analyzer to a frontend over HTTP
and WebSockets. It does **not** replace the CLI, the analyzer modules, the
protocol filters, the statistics implementation or the PCAP export logic. The
CLI entrypoint remains `Backend/main.py`; the API entrypoint is `Backend/app.py`.

The backend uses one central capture manager. Only one capture session can run
at a time, capture continues until stopped, and captured packets remain
available after stopping so they can be inspected and exported.

#### Start the backend

From the project root:

```bash
Backend/venv/bin/python -m uvicorn app:app --app-dir Backend --host 127.0.0.1 --port 8000 --reload
```

Or from the `Backend/` directory:

```bash
cd Backend
source venv/bin/activate
uvicorn app:app --host 127.0.0.1 --port 8000 --reload
```

The API is served at `http://127.0.0.1:8000`.

- Swagger UI: `http://127.0.0.1:8000/docs`
- OpenAPI schema: `http://127.0.0.1:8000/openapi.json`

#### REST endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Health check. |
| `GET` | `/api/interfaces` | List network interfaces. |
| `POST` | `/api/capture/start` | Start a capture session. |
| `POST` | `/api/capture/stop` | Stop the active capture session. |
| `GET` | `/api/capture/status` | Current session status and duration. |
| `GET` | `/api/packets` | List captured packets (`limit`, `offset`, `protocol`, `after`). |
| `GET` | `/api/packets/{packet_id}` | Detailed packet information. |
| `GET` | `/api/statistics` | Traffic statistics and protocol percentages. |
| `GET` | `/api/export/pcap` | Download the current session as a PCAP file. |

`GET /api/interfaces` returns interface objects with `name`, `description`,
`ip`, `mac` and `loopback` fields, plus a `names` list of plain strings.

Start request body:

```json
{
  "interface": "wlan0",
  "protocol": "ALL",
  "packet_limit": 0
}
```

`packet_limit` is optional. `0` means capture continuously until stopped.

Supported protocol filters: `ALL`, `TCP`, `UDP`, `ICMP`, `ARP`, `IP`, `DNS`.

Compatibility aliases used by the existing React client are also available:
`GET /api/status`, `GET /api/stats`, `POST /api/export`,
`POST /api/capture/filter` and `POST /api/capture/clear`.

Notes:

- DNS packets are labelled `DNS` in the packet list. Statistics keep the
  existing `TrafficStatistics` behaviour, where DNS is counted as UDP.
- Packets are only stored and broadcast when they pass the selected filter.
- After stopping, packets and statistics are preserved. Use
  `POST /api/capture/clear` to reset the session.
- Exporting an empty session produces a valid, empty PCAP file.

#### WebSocket streaming

The documented live stream is:

```text
ws://127.0.0.1:8000/ws/capture
```

Messages use an `event` envelope:

```json
{ "event": "new_packet", "data": { "number": 1, "protocol": "TCP" } }
{ "event": "statistics_update", "data": { "total_packets": 1, "total_bytes": 60 } }
{ "event": "status_update", "data": { "status": "capturing" } }
{ "event": "session_reset", "data": {} }
```

On connect the server sends an `init` event containing the current status,
statistics, packets and interfaces.

The existing React client uses `ws://127.0.0.1:8000/ws`, which emits a
compatible `type` envelope (`init`, `packet`, `stats`, `status`, `reset`).
Multiple clients can connect at the same time, and a disconnected client does
not interrupt capture.

#### Linux capture permissions

Packet capture on Linux normally requires `CAP_NET_RAW` (and sometimes
`CAP_NET_ADMIN`). The API returns `403` with a readable message when permission
is denied.

When the Python process cannot open raw sockets, the capture manager
automatically falls back to `dumpcap` (from the Wireshark package) if it is
installed. `dumpcap` usually carries `cap_net_raw` file capabilities, so the
backend can capture without running Python as root. Live frames are read from
`dumpcap`'s classic-pcap stream and go through the same filters, statistics and
WebSocket broadcasting as the Scapy path. Force a specific engine with
`NPA_CAPTURE_ENGINE=scapy` or `NPA_CAPTURE_ENGINE=dumpcap`.

Run only the backend process with elevated privileges if you prefer the Scapy
engine:

```bash
sudo Backend/venv/bin/python -m uvicorn app:app --app-dir Backend --host 127.0.0.1 --port 8000
```

Alternatively, grant the virtual-environment interpreter the required
capabilities:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f Backend/venv/bin/python)"
Backend/venv/bin/python -m uvicorn app:app --app-dir Backend --host 127.0.0.1 --port 8000
```

Remove the capabilities afterwards with:

```bash
sudo setcap -r "$(readlink -f Backend/venv/bin/python)"
```

`setcap` applies to the resolved interpreter, which may be shared with other
Python programs. Use it only with a dedicated interpreter and remove the
capabilities when you are done. Avoid running the whole development environment
as root.

#### Running with the React frontend

The Vite development server proxies `/api` and `/ws` to
`http://127.0.0.1:8000` by default. Start the backend on port 8000, then run:

```bash
cd Frontend
npm install
npm run dev
```

If the backend uses a different port, set `VITE_API_PROXY` for the Vite dev
server and `VITE_API_BASE` / `VITE_WS_URL` for the frontend.

The dashboard loads interfaces from `/api/interfaces`, streams packets and
statistics over `/ws`, and falls back to REST polling if the socket drops.
Capture control, packet details and PCAP export use the REST endpoints. No
additional frontend dependencies are required.

Build the production bundle with:

```bash
cd Frontend
npm run build
```

#### Tests

The API tests use a fake Scapy sniffer, so they do not need root privileges.
The DNS tests cover in-memory and parsed DNS packets:

```bash
Backend/venv/bin/python -m pytest Backend/test_api.py Backend/test_dns.py -q
```

Run the existing analyzer scripts from the `Backend/` directory:

```bash
cd Backend
venv/bin/python test_analyser.py
venv/bin/python test_filter.py
venv/bin/python test_stats.py
```

Real capture should be tested manually on an interface you are authorised to
monitor, with the permissions described above.

## Project Structure

```text
Network_Packet_Analyzer/
│
├── Backend/
│   ├── analyzer/          # Packet analysis, filtering, display and export
│   ├── api/               # FastAPI REST and WebSocket routes
│   ├── capture/           # Existing Scapy capture wrapper (CLI)
│   ├── services/          # Capture manager and JSON serialization
│   ├── statistics/        # Traffic statistics
│   ├── app.py             # FastAPI entrypoint
│   ├── main.py            # Existing CLI entrypoint
│   ├── requirements.txt
│   ├── test_analyser.py
│   ├── test_api.py
│   ├── test_dns.py
│   ├── test_filter.py
│   └── test_stats.py
├── Frontend/              # React frontend
├── captures/              # Saved PCAP files
├── README.md
└── .gitignore
```

## Disclaimer

This tool is intended for educational purposes and authorized network analysis only. Use it only on networks you own or have permission to monitor.