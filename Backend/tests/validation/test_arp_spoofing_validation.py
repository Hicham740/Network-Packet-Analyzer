"""ARP-spoofing validation: labeled benign/attack scenarios (scenarios.py).

ARP-B3 (legitimate NIC replacement) and ARP-B4 (gateway failover flap) are
pinned as measured false positives -- see their notes: B3 is one suspicious
alert with zero confirmed; B4 reaches confirmed because passive observation
cannot distinguish failover from spoofing.  ARP-A4 pins the first-seen
attribution limitation.
"""

import pytest

from scenarios import ARP_SCENARIOS, run_scenario


@pytest.mark.parametrize(
    "scenario", ARP_SCENARIOS, ids=[s.scenario_id for s in ARP_SCENARIOS]
)
def test_arp_spoofing_scenario(scenario):
    outcome = run_scenario(scenario)
    assert outcome["positive"] == scenario.characterized_positive, (
        f"{scenario.scenario_id} ({scenario.title}): expected characterized "
        f"outcome {scenario.characterized_positive}, got {outcome['positive']} "
        f"with {outcome['alert_count']} alert(s) -- {scenario.notes}"
    )
    if scenario.criterion == "confirmed" and outcome["positive"]:
        assert outcome["has_confirmed"]
