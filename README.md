# Network Packet Analyzer

## Description

Network Packet Analyzer is a Python-based tool that captures and analyzes network traffic in real time. It allows users to inspect packets, identify common network protocols, view traffic statistics, filter packets, and save captured traffic for later analysis. A React dashboard streams the same session over REST and WebSockets, and a detection layer reports rule matches, unsupervised anomalies, and supervised per-flow classifications.

The project uses **Scapy** (or `dumpcap`) to capture network packets, **FastAPI** for the backend, and a **React + Vite** frontend.

## Features

- **Live packet capture** over Scapy or `dumpcap`, with start/stop control and protocol filters.
- **Packet analysis** for Ethernet, IP, TCP, UDP, ICMP, DNS and ARP.
- **Traffic statistics** (packets, bytes, protocol mix) and packet/filter views.
- **Bidirectional flow aggregation** for ML inference on completed flows.
- **Rule-based detection**: port scan, SYN flood, ARP spoofing, traffic spike.
- **Unsupervised anomaly detection** (Isolation Forest) over the same flow schema.
- **Supervised multi-class classification** of each completed flow, with confidence gating and a configurable threshold.
- **Dashboard** with live alerts, flow classifications, loading/empty/error states and responsive tables.
- **WebSocket streaming** for packets, stats, alerts and classifications, with REST polling fallback.
- **PCAP export** for Wireshark/tcpdump, generated on the backend and streamed to the browser.

## Technologies

- Python 3.11+ (backend tested on Python 3.14)
- Scapy, `dumpcap` (optional capture fallback)
- FastAPI, Uvicorn, Pydantic
- scikit-learn, joblib (ML artifacts)
- React, Vite, Tailwind CSS
- Wireshark (optional, for exported PCAP files)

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

6. Install the frontend dependencies:

   ```bash
   cd Frontend
   npm install
   cd ..
   ```

7. Optional: install the ML runtime dependencies (already present in the
   backend virtual environment used for this project):

   ```bash
   Backend/venv/bin/python -m pip install scikit-learn joblib
   ```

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

The frontend's `Frontend/.env.local` in this repository proxies to port
**8769**, so the examples use that port. From the project root:

```bash
Backend/venv/bin/python -m uvicorn app:app --app-dir Backend --host 127.0.0.1 --port 8769 --reload
```

To enable the shipped supervised classifier (rule detection and capture work
without it):

```bash
NPA_ML_CLASSIFIER_ENABLED=1 \
NPA_ML_CLASSIFIER_MODEL_PATH=Backend/detection/ml/threat_classifier.joblib \
NPA_ML_CLASSIFIER_PREPROCESSING_PATH=Backend/detection/ml/classifier_preprocessing_pipeline.joblib \
NPA_ML_CLASSIFIER_FEATURE_CONFIG_PATH=Backend/detection/ml/classifier_feature_config.json \
NPA_ML_CLASSIFIER_LABEL_MAPPING_PATH=Backend/detection/ml/label_mapping.json \
Backend/venv/bin/python -m uvicorn app:app --app-dir Backend --host 127.0.0.1 --port 8769 --reload
```

Or from the `Backend/` directory:

```bash
cd Backend
source venv/bin/activate
uvicorn app:app --host 127.0.0.1 --port 8769 --reload
```

The API is served at `http://127.0.0.1:8769`.

- Swagger UI: `http://127.0.0.1:8769/docs`
- OpenAPI schema: `http://127.0.0.1:8769/openapi.json`
- ML status: `http://127.0.0.1:8769/api/ml/status`

#### REST endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Health check. |
| `GET` | `/api/interfaces` | List network interfaces. |
| `POST` | `/api/capture/start` | Start a capture session. |
| `POST` | `/api/capture/stop` | Stop the active capture session. |
| `GET` | `/api/capture/status` | Current session status and duration. |
| `POST` | `/api/capture/filter` | Change the protocol filter mid-session. |
| `POST` | `/api/capture/clear` | Clear packets/statistics for a new session. |
| `GET` | `/api/packets` | List captured packets (`limit`, `offset`, `protocol`, `after`). |
| `GET` | `/api/packets/{packet_id}` | Detailed packet information. |
| `GET` | `/api/statistics` | Traffic statistics and protocol percentages. |
| `GET` | `/api/alerts` | Stored detection alerts (`severity`, `threat_type`, `status`). |
| `GET` | `/api/alerts/{alert_id}` | One stored alert. |
| `DELETE` | `/api/alerts` | Delete all stored alerts. |
| `GET` | `/api/ml/status` | Classifier state, counters and recent classifications. |
| `POST` | `/api/export` | Export metadata and a download URL. |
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

Alert filters accept enum values, e.g.
`GET /api/alerts?severity=high&threat_type=ml_classification&status=confirmed`.
`threat_type` values include `port_scan`, `syn_flood`, `arp_spoofing`,
`traffic_spike`, `ml_anomaly` and `ml_classification`.
`GET /api/ml/status` always returns `200`; when the classifier is disabled or
its artifacts are missing/incompatible, its `enabled`, `has_model` and `error`
fields explain why and counters stay at zero.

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
- PCAP export writes a temporary file on the backend and streams it to the
  browser; no server path is exposed.

#### WebSocket streaming

The documented live stream is:

```text
ws://127.0.0.1:8769/ws/capture
```

Messages use an `event` envelope:

```json
{ "event": "new_packet", "data": { "number": 1, "protocol": "TCP" } }
{ "event": "statistics_update", "data": { "total_packets": 1, "total_bytes": 60 } }
{ "event": "status_update", "data": { "status": "capturing" } }
{ "event": "session_reset", "data": {} }
{ "event": "alert", "data": { "id": 1, "threat_type": "port_scan" } }
{ "event": "alerts_cleared", "data": {} }
{ "event": "ml_classification", "data": { "flow_id": 1, "verdict": "benign" } }
```

On connect the server sends an `init` event containing the current status,
statistics, packets and interfaces.

The existing React client uses `ws://127.0.0.1:8769/ws`, which emits a
compatible `type` envelope (`init`, `packet`, `stats`, `status`, `reset`,
`alert`, `alerts_cleared`, `ml_classification`). For example:

```json
{ "type": "alert", "alert": { "id": 1, "threat_type": "port_scan" } }
{ "type": "ml_classification", "classification": { "flow_id": 1, "verdict": "benign" } }
```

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
sudo Backend/venv/bin/python -m uvicorn app:app --app-dir Backend --host 127.0.0.1 --port 8769
```

Alternatively, grant the virtual-environment interpreter the required
capabilities:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f Backend/venv/bin/python)"
Backend/venv/bin/python -m uvicorn app:app --app-dir Backend --host 127.0.0.1 --port 8769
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
`http://127.0.0.1:8769` (configured in `Frontend/.env.local`). Start the
backend on port 8769, then run:

```bash
cd Frontend
npm install
npm run dev
```

If the backend uses a different port, set `VITE_API_PROXY` for the Vite dev
server and `VITE_API_BASE` / `VITE_WS_URL` for the frontend.

The dashboard loads interfaces from `/api/interfaces`, streams packets and
statistics over `/ws`, and falls back to REST polling if the socket drops.
Capture control, packet details and PCAP export use the REST endpoints. The
Threat Detection page presents stored alerts (rules and anomalies) and the
live per-flow classifier feed on one page, with filters, loading/empty/error
states and detail inspectors. No additional frontend dependencies are
required.

Build the production bundle with:

```bash
cd Frontend
npm run build
```

#### Tests

The full automated suite uses a fake Scapy sniffer, so it does not need root
privileges. Run it from `Backend/`:

```bash
cd Backend
./venv/bin/python -m pytest tests test_api.py test_dns.py -q
```

At the time of writing this reports **193 passed, 8 warnings** and covers
capture lifecycle, packet filtering, statistics, DNS, serialization, the four
detection rules, Isolation Forest mechanics, supervised-classifier training/
loading/inference, alert semantics, WebSocket message shapes and the REST API.

Run the standalone analyzer scripts from the `Backend/` directory:

```bash
cd Backend
venv/bin/python test_analyser.py
venv/bin/python test_filter.py
venv/bin/python test_stats.py
```

Build the frontend to check the production bundle:

```bash
cd Frontend
npm run build
```

Real capture should be tested manually on an interface you are authorised to
monitor, with the permissions described above.

## Detection and ML

Each captured packet goes through the production `DetectionEngine`. The four
rule detectors run on packets/windows; completed bidirectional flows are also
offered to the ML layers. The three mechanisms are deliberately separate:

| Mechanism | Output | Stored as alert? |
| --- | --- | --- |
| Rules (`port_scan`, `syn_flood`, `arp_spoofing`, `traffic_spike`) | Named behaviour with evidence | Yes, for every match (deduplicated per source/destination for 60 s) |
| Isolation Forest (`ml_anomaly`) | Generic "unusual flow/window" score | Yes, only above the configured anomaly threshold |
| Supervised classifier (`ml_classification`) | A category (Benign, DoS, Reconnaissance, ...) with confidence | Only when the top category is non-benign **and** confidence ≥ 0.60 |

Rule alerts are on the Threat Detection page; the same page also shows the
live per-flow classifier feed below the stored alerts. Benign and uncertain
classifications are counted and streamed but never stored as alerts.

### Supervised classifier

The deployed classifier is a `HistGradientBoostingClassifier` trained on the
official **NF-UNSW-NB15-v2** dataset. It uses the same canonical 21 flow
features as the live aggregator, in the same order, with a fitted
`SimpleImputer(median) + RobustScaler` preprocessing pipeline. Artifacts live
in `Backend/detection/ml/`:

```text
threat_classifier.joblib
classifier_preprocessing_pipeline.joblib
classifier_feature_config.json
label_mapping.json
model_metadata.json
```

The loader is strict and fails closed: a bare estimator requires its
preprocessing sidecar, the feature list must exactly equal
`FLOW_FEATURE_NAMES` (names and order), the label mapping must equal the
model's classes, and the estimator must expose `predict_proba`. Any missing or
incompatible artifact disables the classifier with a log line; capture and the
other detectors continue.

**Offline held-out metrics** (measured once on the group-isolated test split
exported by notebook 05; 14,596 flows):

| Metric | Value |
| --- | --- |
| Accuracy | 0.8319 |
| Macro-F1 | 0.4835 |
| Weighted-F1 | 0.8591 |
| Benign false-positive rate | 0.1107 |

These are **offline public-dataset metrics, not live-network accuracy**. The
benchmark is highly imbalanced and rare classes have very small test support
(Worms 9 flows, Shellcode 44, Backdoor 35), so their per-class scores are
indicative only. A predicted category is a model output, not proof of an
attack. See `ML/README.md` and `ML/runs/2026-12-14_nf-unsw-v2/RUN_REPORT.md`
for the full methodology and limitation discussion.

Enable the classifier with the environment variables shown in
[Start the backend](#start-the-backend). `NPA_ML_CLASSIFIER_ENABLED=1` is
required; the default is disabled. The confidence gate is
`ml_classifier_min_confidence` in `Backend/detection/config.py` (0.60); below
it the verdict is `uncertain`, no category is asserted, and no alert is stored.

### Isolation Forest status

The unsupervised Isolation Forest path is implemented and covered by tests,
but **its trained artifacts are not present in this checkout**
(`isolation_forest.joblib`, `feature_config.json`,
`preprocessing_pipeline.joblib`), so it is disabled and was not verified live.
Enable it with `NPA_ML_ENABLED=1` and the `NPA_ML_*` path variables after
training/exporting the artifacts in Colab. This is a documented limitation, not
a silent feature.

### Configuration

Most runtime configuration is read from environment variables at backend
startup (restart to change):

| Variable | Purpose |
| --- | --- |
| `NPA_ML_CLASSIFIER_ENABLED` | Enable the supervised classifier (`1`, `true`, `yes`). |
| `NPA_ML_CLASSIFIER_MODEL_PATH` | Path to `threat_classifier.joblib`. |
| `NPA_ML_CLASSIFIER_PREPROCESSING_PATH` | Path to the fitted preprocessing pipeline. |
| `NPA_ML_CLASSIFIER_FEATURE_CONFIG_PATH` | Path to the ordered feature list. |
| `NPA_ML_CLASSIFIER_LABEL_MAPPING_PATH` | Path to the label mapping. |
| `NPA_ML_ENABLED` | Enable the Isolation Forest detector. |
| `NPA_ML_MODEL_PATH` | Isolation Forest model bundle. |
| `NPA_ML_FEATURE_CONFIG_PATH` | Isolation Forest feature contract. |
| `NPA_ML_PREPROCESSING_PATH` | Isolation Forest preprocessing pipeline. |
| `NPA_CAPTURE_ENGINE` | `auto` (default), `scapy` or `dumpcap`. |
| `NPA_CORS_ORIGINS` | Comma-separated allowed origins (default `*` for local development). |

The confidence threshold, flow timeouts/caps, alert cooldown and other numeric
settings live in `Backend/detection/config.py`.

## Project Structure

```text
Network_Packet_Analyzer/
│
├── Backend/
│   ├── analyzer/          # Packet analysis, filtering, display and export
│   ├── api/               # FastAPI REST and WebSocket routes
│   ├── capture/           # Existing Scapy capture wrapper (CLI)
│   ├── detection/         # Rules, Isolation Forest, supervised classifier
│   │   └── ml/            # Flow schema, aggregator and ML artifacts
│   ├── services/          # Capture manager and JSON serialization
│   ├── statistics/        # Traffic statistics
│   ├── tests/             # Detection + validation test suite
│   ├── app.py             # FastAPI entrypoint
│   ├── main.py            # Existing CLI entrypoint
│   ├── requirements.txt
│   ├── test_analyser.py
│   ├── test_api.py
│   ├── test_dns.py
│   ├── test_filter.py
│   └── test_stats.py
├── Frontend/              # React + Vite dashboard
├── ML/                    # Colab notebooks, README and training run outputs
├── captures/              # Saved PCAP files (CLI)
├── README.md
└── .gitignore
```

## Known Limitations

- The quoted classifier metrics are **offline NF-UNSW-NB15-v2 results**, not
  live-network accuracy. Traffic capture on a real network will encounter
  different flow mixes and may perform worse.
- Rare attack classes have very small test support; their per-class scores and
  the macro-F1 are sensitive to a handful of flows.
- The Isolation Forest artifacts are not included in this checkout, so that
  detector is disabled until trained artifacts are supplied.
- Flow-level detection only fires when a flow completes (FIN/RST or the
  inactive/active timeout), so very long flows are judged at timeout
  boundaries.
- The API has no authentication and CORS defaults to `*`. Run it on
  `127.0.0.1` for local use; do not expose it to an untrusted network without
  adding authentication, TLS and a restrictive origin list.
- Live capture requires `CAP_NET_RAW`/`CAP_NET_ADMIN` (or the `dumpcap`
  fallback). The backend reports a readable error when permissions are
  missing.
- The backend retains a bounded in-memory packet/alert buffer; this is not a
  long-term packet archive.

## Disclaimer

This tool is intended for educational purposes and authorized network analysis only. Use it only on networks you own or have permission to monitor.