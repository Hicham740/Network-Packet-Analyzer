# Network Packet Analyzer

> **Real-time packet capture with a live dashboard and three layers of threat detection — rules, anomaly detection, and supervised ML classification.**

Capture traffic from a network interface, watch packets and statistics stream
into a React dashboard over WebSockets, inspect every alert, and export the
session as a PCAP for Wireshark. Packets are grouped into bidirectional
**flows** (one conversation between two endpoints); completed flows are also
classified by a machine-learning model trained on the NF-UNSW-NB15-v2 dataset.

## What you get

- **Live capture** — start/stop, protocol filter (`ALL`, `TCP`, `UDP`, `ICMP`,
  `ARP`, `IP`, `DNS`), packet table with per-packet details.
- **Traffic statistics** — packets, bytes, and protocol mix for the session.
- **Rule-based detection** — port scan, SYN flood, ARP spoofing, traffic spike,
  each with stored evidence explaining *why* it fired.
- **Anomaly detection** — Isolation Forest over flow features (see status note
  under [Detection](#detection)).
- **Supervised ML classification** — every completed flow is labelled
  `Benign`/`DoS`/`Reconnaissance`/… with a confidence. Only confident
  malicious verdicts (confidence ≥ 0.60) become alerts; low-confidence flows
  are reported as **uncertain**, never guessed.
- **Threat Detection page** — one page for everything: stored alerts first,
  then the live per-flow classification feed (category, verdict, confidence,
  endpoints, top probabilities), each with filters and an inspector.
- **PCAP export** — download the current session and open it in
  Wireshark/tcpdump.

## Tech stack

| Layer | Technology |
|---|---|
| Backend | Python, FastAPI, Uvicorn, Scapy (fallback: `dumpcap`) |
| Detection | Hand-written rules, Isolation Forest, HistGradientBoosting classifier (scikit-learn) |
| Frontend | React, Vite, Tailwind CSS |
| Transport | REST + WebSockets (polling fallback if the socket drops) |

## Quick start

**Prerequisites:** Python 3.11+, Node.js 18+, and permission to capture on the
interface you choose (see [Permissions](#linux-capture-permissions)). On Linux,
`dumpcap` (Wireshark tools) is used automatically when Python cannot open raw
sockets.

```bash
git clone <repository-url>
cd Network_Packet_Analyzer

# 1. Backend dependencies
python3 -m venv Backend/venv
Backend/venv/bin/python -m pip install -r Backend/requirements.txt

# 2. Frontend dependencies
cd Frontend && npm install && cd ..
```

Run the backend (terminal 1) — this command also enables the shipped ML
classifier:

```bash
NPA_ML_CLASSIFIER_ENABLED=1 \
NPA_ML_CLASSIFIER_MODEL_PATH=Backend/detection/ml/threat_classifier.joblib \
NPA_ML_CLASSIFIER_PREPROCESSING_PATH=Backend/detection/ml/classifier_preprocessing_pipeline.joblib \
NPA_ML_CLASSIFIER_FEATURE_CONFIG_PATH=Backend/detection/ml/classifier_feature_config.json \
NPA_ML_CLASSIFIER_LABEL_MAPPING_PATH=Backend/detection/ml/label_mapping.json \
Backend/venv/bin/python -m uvicorn app:app --app-dir Backend --host 127.0.0.1 --port 8000
```

Run the frontend (terminal 2):

```bash
cd Frontend && npm run dev
```

Open **http://localhost:5173**, choose an interface, and start a capture.
The API docs are at http://127.0.0.1:8000/docs. If port 8000 is taken, run the
backend with `--port 8769` and add `VITE_API_PROXY=http://127.0.0.1:8769` to
`Frontend/.env.local`.

Prefer the original command-line tool? Run `sudo Backend/venv/bin/python
Backend/main.py` from `Backend/` — it prompts for interface, filter, and
whether to save a PCAP.

## How it works

```text
Interface ──► capture (Scapy / dumpcap) ──► packet buffer + statistics
                                          └─► rule detectors ──► stored alerts ──┐
Network flows (bidirectional aggregator) ──► Isolation Forest ─► anomaly alerts ─┤
                                        └──► ML classifier ──► classifications ───┘
                                                    │
REST + WebSocket ──► React dashboard (packets, alerts, classifications, export)
```

- One capture session runs at a time; packets stay available after you stop.
- Alerts are deduplicated per threat type + endpoints for 60 s.
- The classifier only ever sees completed flows, using the same 21 features
  (sizes, durations, flags, TTLs, packet-size buckets, window sizes…) in
  training and in live capture — the backend refuses to load a model whose
  feature order or labels do not match exactly.

## Detection

| Mechanism | Says | Becomes an alert? |
|---|---|---|
| Rules | “This looks like a port scan” (+ evidence) | Yes, on every match |
| Isolation Forest | “This flow/window is unusual” (no category) | Yes, above the anomaly threshold |
| Supervised classifier | “This flow resembles category X (p %)” | Only if non-benign **and** confidence ≥ 0.60 |

### ML classifier — honest numbers

The deployed model is a `HistGradientBoostingClassifier` trained on the
official **NF-UNSW-NB15-v2** dataset (2.39M flows → 97,332 unique after
deduplication; group-isolated train/validation/test splits so no conversation
straddles splits). Measured **once** on the held-out test split (14,596 flows):

| Accuracy | Macro-F1 | Weighted-F1 | Benign false-positive rate |
|---|---|---|---|
| 0.8319 | 0.4835 | 0.8591 | 0.1107 |

These are **offline benchmark results, not live-network accuracy** — your
traffic will differ, and rare classes (Worms: 9 test flows) have very small
support. Probabilities are model vote fractions, not calibrated odds, and a
prediction is never proof of an attack. Full methodology, notebooks, and run
reports: [`ML/README.md`](ML/README.md) and
[`ML/runs/2026-12-14_nf-unsw-v2/`](ML/runs/2026-12-14_nf-unsw-v2/).

> **Isolation Forest status:** the detector is implemented and unit-tested,
> but its trained artifacts are not included in this repository, so it stays
> disabled until you train/export them (notebooks 02–04) and set
> `NPA_ML_ENABLED=1`.

## API at a glance

| Endpoint | Purpose |
|---|---|
| `GET /api/health`, `GET /api/interfaces` | Status, capture interfaces |
| `POST /api/capture/start` · `/stop` · `/filter` · `/clear` | Session control |
| `GET /api/packets`, `GET /api/packets/{id}` | Packet list / details |
| `GET /api/statistics` | Session statistics |
| `GET /api/alerts` · `GET /api/alerts/{id}` · `DELETE /api/alerts` | Stored alerts (filter by `severity`, `threat_type`, `status`) |
| `GET /api/ml/status` | Classifier state, counters, recent flows — always `200`, even when disabled |
| `GET /api/export/pcap` | Download the session as PCAP |

WebSockets: `ws://127.0.0.1:8000/ws` (React client, `type` envelope) and
`ws://127.0.0.1:8000/ws/capture` (`event` envelope) stream `packet`, `stats`,
`alert`, `alerts_cleared`, and `ml_classification` messages.

### Key configuration (environment, restart to change)

| Variable | Meaning |
|---|---|
| `NPA_ML_CLASSIFIER_ENABLED=1` | Enable the supervised classifier |
| `NPA_ML_CLASSIFIER_*_PATH` | The five artifact paths in `Backend/detection/ml/` |
| `NPA_ML_ENABLED=1` | Enable Isolation Forest (needs its artifacts) |
| `NPA_CAPTURE_ENGINE` | `auto` (default), `scapy`, or `dumpcap` |
| `NPA_CORS_ORIGINS` | Allowed origins (default `*` — local development only) |

The 0.60 confidence gate, flow timeouts, and alert cooldown live in
[`Backend/detection/config.py`](Backend/detection/config.py).

## Linux capture permissions

Capture normally needs `CAP_NET_RAW`/`CAP_NET_ADMIN`; the API returns a
readable `403` if denied. Easiest options: let the backend fall back to
`dumpcap` (usually pre-granted by Wireshark's installer), run only the backend
with `sudo`, or grant the venv interpreter capabilities with `setcap` (remove
them afterwards with `setcap -r`). Details in the ML/backend docs.

## Tests

```bash
cd Backend && ./venv/bin/python -m pytest tests test_api.py test_dns.py -q
# 193 passed (capture, rules, ML mechanics, API, WebSockets — no root needed)

cd Frontend && npm run build
```

## Project structure

```text
Backend/    FastAPI app, capture, detection rules + ML, tests
Frontend/   React dashboard (Dashboard, Statistics, Threat Detection, …)
ML/         Colab notebooks, ML guide, training-run outputs & test split
```

## Known limitations

- Offline ML metrics do not guarantee live performance; rare-class scores rest
  on very few flows.
- Isolation Forest artifacts are not shipped (detector disabled — see above).
- Flows are judged on completion (FIN/RST or timeout), so long flows are
  evaluated at timeout boundaries.
- **No authentication, CORS `*` by default** — run locally on `127.0.0.1`;
  do not expose the API to an untrusted network.
- Packet/alert buffers are in-memory and bounded, not a long-term archive.

## Disclaimer

For education and authorized analysis only. Capture only on networks you own
or are permitted to monitor. PCAP exports contain raw headers/payloads and may
include sensitive data — handle them as evidence.
