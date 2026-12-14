# Detection Engine Validation Report

Measured validation of the four rule-based detectors (port scan, SYN flood,
ARP spoofing, traffic spike) using synthetic Scapy packets at **production
default thresholds** (`Backend/detection/config.py`). Every number below was
produced by running the scenarios in `Backend/tests/validation/` — nothing
is estimated or invented.

Reproduce it yourself:

```bash
# Per-scenario outcomes + metrics table
Backend/venv/bin/python Backend/tests/validation/run_metrics.py

# The validation test suite (characterization pins)
Backend/venv/bin/python -m pytest Backend/tests/validation -q
```

---

## 1. Metrics, in simple language

Each scenario is labelled *attack* (ideal: alert) or *benign* (ideal:
silent). Comparing "should it alert?" with "did it alert?":

| Term | Meaning |
|---|---|
| **TP** (true positive) | Attack scenario → alert raised. The detector caught it. |
| **FN** (false negative) | Attack scenario → silence. The detector missed it. |
| **FP** (false positive) | Benign scenario → alert raised. A false alarm. |
| **TN** (true negative) | Benign scenario → silence. Correctly left alone. |

- **Precision** = TP / (TP + FP). *"Of all the alerts raised, how many were real?"* Low precision = lots of false alarms.
- **Recall** = TP / (TP + FN). *"Of all the attacks, how many did we catch?"* Low recall = many misses.
- **F1-score** = harmonic mean of precision and recall. One number balancing both; 1.0 is perfect, 0.0 is useless.

A scenario counts as "detected" at the level its label requires:
`criterion="any"` means at least a *suspicious* alert; `"confirmed"` means
at least one *confirmed* alert (used where the scenario is sized to the
confirmed threshold).

## 2. Results (measured)

### Overall

| TP | FP | TN | FN | Precision | Recall | F1 |
|---:|---:|---:|---:|---:|---:|---:|
| 15 | 3 | 16 | 3 | **0.8333** | **0.8333** | **0.8333** |

### Per rule

| Rule | TP | FP | TN | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Port scan | 4 | 0 | 5 | 1 | 1.0000 | 0.8000 | 0.8889 |
| SYN flood | 3 | 0 | 5 | 1 | 1.0000 | 0.7500 | 0.8571 |
| ARP spoofing | 4 | 2 | 2 | 0 | 0.6667 | 1.0000 | 0.8000 |
| Traffic spike | 4 | 1 | 4 | 1 | 0.8000 | 0.8000 | 0.8000 |

37 labelled scenarios (19 attack, 18 benign), plus 2 full-engine benign
workload tests that are not part of the per-rule metrics.

### Per-scenario verdicts

**Port scan** (10s window; 10 suspicious / 25 confirmed distinct ports;
only SYN/UDP initiators counted)

| ID | Scenario | Verdict |
|---|---|---|
| PS-B1 | Normal browsing, 3 ports, many packets | TN |
| PS-B2 | Several services on different servers | TN |
| PS-B3 | 60 retries to the same port | TN |
| PS-B4 | Server replies to ephemeral ports | TN |
| PS-B5 | Many short connections, cycling 3 ports for a minute | TN |
| PS-A1 | Fast SYN scan, 30 ports | TP |
| PS-A2 | Threshold scan, exactly 10 ports | TP |
| PS-A3 | UDP scan, 15 ports | TP |
| PS-A4 | Scan mixed with normal data traffic | TP |
| PS-A5 | Slow stealth scan, 1 port / 2 s for 30 s | **FN** |

**SYN flood** (100 suspicious / 500 confirmed pending handshakes per service)

| ID | Scenario | Verdict |
|---|---|---|
| SF-B1 | 20 normal completed handshakes | TN |
| SF-B2 | 30 retransmissions of one flow | TN |
| SF-B3 | 60 high-volume legitimate connections | TN |
| SF-B4 | 40 incomplete handshakes (packet loss) | TN |
| SF-B5 | Flash crowd: 90 users completing handshakes | TN |
| SF-A1 | 150 spoofed SYNs, no ACKs | TP |
| SF-A2 | 600 SYNs | TP (confirmed) |
| SF-A3 | 130 SYNs, 20 completions | TP |
| SF-A4 | Low-and-slow flood, 120 SYNs over 60 s | **FN** |

**ARP spoofing** (confirm at 3 conflicts / 5 min; re-baseline after 300 s silence)

| ID | Scenario | Verdict |
|---|---|---|
| ARP-B1 | Normal requests/replies, consistent mapping | TN |
| ARP-B2 | Many hosts, distinct mappings | TN |
| ARP-B3 | Legitimate NIC/MAC replacement | **FP** (1 suspicious, 0 confirmed) |
| ARP-B4 | Gateway failover flap (2 MACs alternate) | **FP** (reaches confirmed) |
| ARP-A1 | Single conflicting claim | TP (suspicious) |
| ARP-A2 | Repeated conflicts, owner silent | TP (confirmed) |
| ARP-A3 | Active spoofing, victim keeps answering | TP (confirmed) |
| ARP-A4 | Attacker claims IP *before* the owner | TP* (alert fires; attribution inverted) |

**Traffic spike** (60 s median baseline; 3× factor; floors 50 pps global /
25 pps per-host; 3 consecutive seconds to confirm)

| ID | Scenario | Verdict |
|---|---|---|
| TS-B1 | Stable low traffic (5 pps) | TN |
| TS-B2 | Stable high traffic (200 pps sustained) | TN |
| TS-B3 | Bursts below threshold (45 vs 60 pps bar) | TN |
| TS-B4 | Five hosts, steady 100 pps aggregate | TN |
| TS-B5 | Gradual morning ramp (+8 %/s, 10→~100 pps) | **FP** (suspicious only) |
| TS-A1 | Sudden global spike (3 hosts → 120 pps) | TP |
| TS-A2 | Sustained spike (150 pps × 3 s) | TP (confirmed) |
| TS-A3 | Single-host spike amid steady hosts | TP (per-host attribution) |
| TS-A4 | One-second spike, then host silence | TP |
| TS-A5 | Slow exfiltration step (5 → 14 pps) | **FN** |

## 3. False positives found — causes and decisions

### FP-1 · ARP-B3 legitimate MAC change → 1 suspicious alert (never confirmed)
**Rule:** ARP spoofing. **Cause:** when a NIC is replaced, the first claim by
the new MAC contradicts the first-seen baseline. At that moment the engine
*cannot* distinguish "new card" from "first spoof packet" — they are
packet-identical. It correctly raises only a *suspicious* alert; after the
old MAC has been silent for the 300 s quiet period it re-baselines and
alerts stop (verified: exactly 1 alert, 0 confirmed).
**Decision:** no code change. Suppressing the first conflict would blind the
engine to the start of a real spoof. This is the intended suspicious/
confirmed trade-off, documented in the rule docstring.

### FP-2 · ARP-B4 gateway failover flap → confirmed alert
**Rule:** ARP spoofing. **Cause:** two MACs alternately claiming one IP is
passively indistinguishable from two hosts fighting over a spoofed mapping.
ARP has no authentication, so no passive rule can prove which claimant is
legitimate.
**Decision:** no code change (a "fix" would require switch-side knowledge —
Dynamic ARP Inspection / CAM table — i.e. an architectural change, out of
scope). Operator guidance: on segments with redundant gateways, corroborate
confirmed ARP alerts against the switch CAM table before acting, and raise
`arp_confirmed_conflicts` in `config.py` if your segment flaps legitimately.

### FP-3 · TS-B5 gradual ramp → suspicious alerts only
**Rule:** traffic spike (global + host scopes). **Cause:** the trailing 60 s
median lags an exponential ramp; at ~86 pps vs a 28 pps median it crosses the
3× bar until the median catches up. Alerts were MEDIUM/suspicious and never
confirmed (the consecutive-spike counter resets as the median rises).
**Decision:** no code change. A 10× rise in 30 s *is* unusual traffic; a
suspicious-level note that the operator can dismiss is proportionate, and
the alert is self-limiting. Observed side-effect to know about: a single-host
event alerts in *both* scopes (global + host) — they carry different
information (link impact vs culprit host), so both are kept.

## 4. False negatives found — causes and decisions

### FN-1 · PS-A5 slow stealth port scan (1 port / 2 s)
**Rule:** port scan. **Cause:** with a 10 s window, at most ~5 distinct ports
are ever in-window, below the 10-port suspicious bar. This is the classic
window-evasion trade-off: longer windows catch slow scans but also accuse
legitimate diverse browsing.
**Decision:** no threshold lowering (per instructions and by design). If your
threat model includes slow scans, lengthen `port_scan_window_seconds` or
lower `port_scan_suspicious_ports` in `config.py` — that is operator policy,
measured here so the choice is informed.

### FN-2 · SF-A4 low-and-slow SYN flood (120 SYNs over 60 s)
**Rule:** SYN flood. **Cause:** pending entries expire after the 10 s window
(mirroring real server backlog timeouts), so pending never exceeds ~20.
**Decision:** no change. A flood this slow does not exhaust a backlog, so it
is not the DoS the rule exists to catch; counting forever-old SYNs would
eventually FP every lossy network (see SF-B4).

### FN-3 · TS-A5 slow exfiltration step (5 → 14 pps)
**Rule:** traffic spike. **Cause:** 14 pps is below both the 3× median bar
(15) and the 25 pps per-host absolute floor, which exists so small-baseline
noise never alerts.
**Decision:** no change. Detecting sub-3×, sub-floor behaviour would require
either much lower floors (false alarms on every quiet LAN) or a different
detector (e.g. byte-volume per flow) — a new feature, not a fix.

### Attribution note (not counted as FN) · ARP-A4 attacker-first
The alert fires, but the *victim's* MAC is reported as the conflicting
claimant because the attacker's claim arrived first and became the baseline.
Detection works; attribution is inverted. Mitigation is operational
(cross-check the switch CAM table), as documented in the rule.

## 5. Fixes applied during validation

No production detection code was changed — every measured FP/FN above is a
documented trade-off of the existing design, and "fixes" would have meant
lowering thresholds or adding architecture, both against the brief.

Two *test-harness* corrections were made while measuring:

1. `scenarios.py::run_scenario` now reports `has_confirmed` computed over
   **all** alerts (display truncates to 5; SF-A2's confirmed alert is the
   501st). Without this, the confirmed-criterion tests read a truncated list.
2. TS-B5's characterized outcome was corrected from an initial guess
   (`False`) to the measured reality (`True`, suspicious-level FP) after the
   first full metrics run — the characterization pin now matches the engine.

After these, the full suite is green:

```bash
Backend/venv/bin/python -m pytest Backend/test_api.py Backend/test_dns.py \
  Backend/test_analyser.py Backend/test_filter.py Backend/test_stats.py \
  Backend/tests/detection Backend/tests/validation -q
# 139 passed  (100 pre-existing + 39 validation)
```

## 6. Real-world laboratory validation (isolated environments only)

**Rules:** test only on localhost, a private host-only/virtual network, or
machines you own and control. Never scan or flood public or third-party
addresses. Do **not** run SYN-flood traffic generators against anything —
the SYN-flood validation above is synthetic for a reason; inside an isolated
VM you may replay *captured* patterns at low rate if you must, but it is
unnecessary.

Setup sketch:

```text
  Host:  backend + frontend + Wireshark/tcpdump
    |  host-only / private vSwitch (no NAT to the internet needed)
  VM-1:  Ubuntu "victim" you control (target)
  VM-2:  Kali "attacker" you control (scanner)   [optional]
```

1. **Port scan (authorised, your VM only).** In VM-2 or on the host:
   `nmap -sS --top-ports 50 <VM-1-private-IP>` (SYN scan needs root/CAP_NET_RAW
   in the VM — that's the lab's own privilege, fine). During the scan the
   backend (capturing the lab interface) should raise port-scan alerts:
   suspicious at 10 distinct ports, confirmed at 25. Cross-check with
   `tcpdump -i <iface> host <VM-1-ip>` on the host.
2. **Slow scan comparison.** `nmap -sS -T1 --top-ports 15 <VM-1-ip>` scans
   slowly; expect *no* alert — this reproduces measured FN-1 live and shows
   the window trade-off.
3. **Traffic spike.** From VM-1, generate a burst you own, e.g.
   `ping -i 0.01 -c 300 <VM-2-ip>` or a small `iperf3`/`hping3` burst *to
   your other lab VM only*, after ~30 s of quiet baseline. Expect a
   per-host spike alert naming VM-1's IP.
4. **ARP spoofing (lab LAN only, both VMs yours).** With Scapy in VM-2 send a
   few forged ARP replies claiming the gateway IP is at VM-2's MAC
   (`sendp(ARP(op=2, psrc=<gw>, pdst=<vm1>, hwsrc=<vm2-mac>))`, a handful of
   packets) — expect suspicious, then confirmed after repeated claims while
   VM-1 keeps answering. Restore ARP caches afterwards (`arp -d` / reboot VM).
5. **Benign control.** Browse/generate ordinary traffic between your VMs for
   a few minutes and confirm silence — the live equivalent of TS-B2/SF-B3.

In all cases compare the UI/API alerts (`GET /api/alerts`) against a
`tcpdump`/Wireshark capture of the same window: the pcap is ground truth for
what the detector saw.

## 7. Remaining limitations (measured, not hypothetical)

- **Evasion by slowness** is real and quantified: port scans slower than
  ~1 port/2 s (PS-A5), SYN floods spread over minutes (SF-A4), and
  sub-3×/sub-floor exfiltration (TS-A5) are missed *by design trade-off*.
- **ARP attribution** cannot be proven passively: failover flaps FP
  (ARP-B4), NIC changes FP once at suspicious level (ARP-B3), and a
  pre-baseline attacker inverts attribution (ARP-A4).
- **Scope duplication:** single-host spikes alert in both global and host
  scope (different information, but two rows).
- The benign corpus is synthetic and small; production networks will have
  additional oddities (NAT/proxy aggregation for port scans, VRRP as above,
  backup windows resembling TS-B5 ramps). Treat suspicious alerts as
  triage hints, confirmed alerts as investigate-now — which is how the
  severities are labelled.
- Metrics are scenario-level (37 hand-built cases), not packet-level
  statistics over live traffic; precision/recall describe this scenario set
  at production thresholds, not universal guarantees.

## 8. Files in this validation suite

```text
Backend/tests/validation/
  scenarios.py                  labeled scenarios + runner + metric scoring
  packet_builders.py            synthetic Scapy packet factories (shared)
  conftest.py                   sys.path setup
  run_metrics.py                prints actual outcomes + TP/FP/TN/FN/P/R/F1
  test_port_scan_validation.py  PS-B1..B5, PS-A1..A5 characterization tests
  test_syn_flood_validation.py  SF-B1..B5, SF-A1..A4
  test_arp_spoofing_validation.py  ARP-B1..B4, ARP-A1..A4
  test_traffic_spike_validation.py TS-B1..B5, TS-A1..A5
  test_benign_traffic.py        full-engine mixed benign workloads (silence)
  VALIDATION_REPORT.md          this report
```

Commands:

```bash
Backend/venv/bin/python Backend/tests/validation/run_metrics.py
Backend/venv/bin/python -m pytest Backend/tests/validation -q
```
