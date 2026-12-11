"""Detection rules package.

Each submodule implements one independent rule with the same tiny protocol:

* ``check(packet) -> Alert | None`` -- examine one packet, maybe report.
* ``reset()`` -- forget all state (called on a new capture session).

Keeping rules independent is deliberate: a new rule can be added by writing
one file and registering it in ``DetectionEngine`` without touching the
existing rules.
"""

from detection.rules.arp_spoofing import ArpSpoofingRule
from detection.rules.port_scan import PortScanRule
from detection.rules.syn_flood import SynFloodRule
from detection.rules.traffic_spike import TrafficSpikeRule

__all__ = [
    "ArpSpoofingRule",
    "PortScanRule",
    "SynFloodRule",
    "TrafficSpikeRule",
]
