# Network Packet Analyzer — Frontend

Desktop-oriented React console for the Network Packet Analyzer project. It provides
capture control, a live packet table, frame inspection, traffic statistics and PCAP
export over the Python capture backend's HTTP/WebSocket API.

The interface is built to feel like a network operations console: compact panels,
monospace telemetry, protocol colour coding and no decorative animation.

## Stack

- React 18 + React Router 6
- Vite 5
- Tailwind CSS 3
- Hand-written SVG charts (no chart library)
- WebSocket streaming with REST polling fallback

## Quick start

```bash
cd Frontend
npm install
npm run dev          # http://127.0.0.1:5173
```

The dev server proxies `/api` and `/ws` to `http://127.0.0.1:8000` through
`vite.config.js`.

Production build:

```bash
npm run build        # output in Frontend/dist
npm run preview
```

## Backend unavailable behavior

There is no simulated data. Every packet, statistic and export comes from the
backend. If `GET /api/status` fails (backend not running, no FastAPI service yet,
etc.) the console:

- shows an amber **Backend offline** strip with a **Retry backend** button;
- keeps the dashboard, tables and charts empty until the service is reachable;
- leaves capture controls disabled/erroring until the API is back;
- reconnects when you press **Retry backend** or reload the page.

## Environment variables

See `.env.example`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `VITE_API_BASE` | `/api` | REST base path or absolute URL (`http://host:8000/api`). |
| `VITE_WS_URL` | derived | Explicit WebSocket URL. Otherwise derived from the page host or `VITE_API_BASE`. |
| `VITE_API_PROXY` | `http://127.0.0.1:8000` | Dev-server proxy target for `/api` and `/ws`. Used by `vite.config.js` at startup. |

## Expected backend contract

The frontend tolerates several response shapes (snake_case or camelCase, wrapped or
bare objects), but the canonical contract is:

### REST

| Method | Path | Body / response |
| --- | --- | --- |
| `GET` | `/api/status` | `{ state, interface, protocol, packet_limit, captured, started_at, elapsed, error }`. `state` is `idle`, `capturing`, `stopped` or `error`. |
| `GET` | `/api/interfaces` | `[{ name, description, ip, mac, loopback }]` (or `{ interfaces: [...] }`). |
| `GET` | `/api/stats` | `{ total_packets, total_bytes, duration_seconds, protocols: { TCP, UDP, ... }, series: [{ t, packets, bytes }] }`. |
| `GET` | `/api/packets?after=&limit=&protocol=` | `{ packets: [summary], total, buffered, dropped }`. |
| `GET` | `/api/packets/{id}` | Packet detail: summary fields plus `layers` and `payload`. |
| `POST` | `/api/capture/start` | `{ interface, protocol, packet_limit }` → status. |
| `POST` | `/api/capture/stop` | → status. |
| `POST` | `/api/capture/filter` | `{ protocol }` → status. Changing the filter while capturing applies it live. |
| `POST` | `/api/capture/clear` | Clears the session buffer. |
| `POST` | `/api/export` | `{ filename, packets, bytes, download_url }`. |
| `GET` | `/api/export/download/{filename}` | Raw PCAP bytes. |

Packet summary:

```json
{
  "id": 1,
  "number": 1,
  "time": 1733590000.123,
  "protocol": "TCP",
  "source": "192.168.1.24",
  "destination": "140.82.121.4",
  "src_port": 49153,
  "dst_port": 443,
  "length": 112,
  "info": "49153 → 443 [PSH, ACK] Seq=... Ack=... Win=... Len=..."
}
```

Packet detail (`GET /api/packets/{id}`):

```json
{
  "packet": { "...summary fields...": true },
  "layers": {
    "ethernet": { "source_mac": "...", "destination_mac": "...", "ether_type": 2048 },
    "ip": { "source_ip": "...", "destination_ip": "...", "ttl": 64, "protocol": 6 },
    "tcp": { "source_port": 49153, "destination_port": 443, "flags": "PA", "window_size": 64240 }
  },
  "payload": { "hex": "47455420...", "ascii": "GET ...", "length": 76 }
}
```

Recognised layer keys: `ethernet`, `arp`, `ip`, `ipv6`, `tcp`, `udp`, `icmp`, `dns`,
`other`. DNS layers may expose `questions[]` and `answers[]`. Payload may also be a
hex string or a byte array.

### WebSocket

Connect to `/ws`. Messages are JSON:

- `init` — `{ type: "init", status, stats, packets, interfaces }`
- `update` — `{ type: "update", status, stats, packets }` (any subset)
- `packet` — `{ type: "packet", packet }`
- `stats` / `status` — `{ type: "stats" | "status", ... }`
- `reset` / `cleared` — reset the local session
- `error` — `{ type: "error", message }`

A bare packet object is also accepted. If the socket cannot be established or drops,
the console falls back to polling `/api/status`, `/api/stats` and `/api/packets`
every four seconds and keeps reconnecting.

## Data limits

- Frontend packet buffer is capped at **5,000** frames (oldest dropped first).
- Packet detail cache is capped, oldest evicted first.
- Table rendering limit is user-selectable (100–2,000 rows) and defaults to 500.
- Traffic chart keeps the last 120 one-second samples.
- Payload hex view shows at most 4,096 bytes with an explicit truncation note.

The backend remains the source of truth for the session buffer and PCAP export.

## Features

- **Dashboard** — capture control (interface, protocol filter, start/stop), status,
  four summary cards, live traffic chart, protocol donut, captured packet table and a
  three-tab packet inspector (Summary / Headers / Payload).
- **Statistics** — totals, per-protocol counts and shares, donut, traffic chart and a
  session record.
- **Capture Settings** — backend interface list, protocol filter, packet limit, session
  state, clear/reset with confirmation and the detected-interface table.
- **Export** — available packet count, PCAP format, buffer composition, export status
  and download link.
- **About** — project description, architecture, technologies, purpose and an
  authorised-use disclaimer.

Rows are selected to inspect details; selecting a row pauses table auto-follow so the
selected frame does not scroll away. Display filters/search only affect rendering and
never change the backend capture filter.

## Project layout

```
src/
  components/   capture panel, table, inspector, charts, layout, icons
  pages/        Dashboard, Statistics, Settings, Export, About
  services/     REST client, normalisers and WebSocket message parsing
  state/        CaptureContext (session state, WebSocket/polling, actions)
  utils/        formatting and protocol helpers
```

## Notes and limitations

- Capture requires a running backend with root / `CAP_NET_RAW` privileges. The browser
  never opens a capture socket itself.
- Statistics and packet timestamps are rendered in 24-hour local time.
- The frontend only calls the documented API; it does not import Python modules.
- Use this tool only on networks you own or are explicitly authorised to monitor.
  Captured traffic may contain credentials and personal data.

## Verification performed

- `npm install` and `npm run build` complete successfully.
- Offline state verified in headless Chrome with no backend: amber "Backend offline"
  banner, empty dashboard/table/charts, no simulated packets, no runtime errors.
- Live mode verified against a temporary FastAPI-compatible mock (not part of the
  repository): LIVE WebSocket connection, interface discovery, streaming packets,
  detail endpoint, filter change, stop, clear and export URL resolution.
- Backend-generated PCAP export download link resolution verified against the mock.
- Demo modes and synthetic data generators were removed from the frontend.
