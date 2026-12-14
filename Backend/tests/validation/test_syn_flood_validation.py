"""SYN-flood validation: labeled benign/attack scenarios (scenarios.py).

SF-A4 (low-and-slow flood) is pinned as a known false negative: the 10s
pending window expires entries before they accumulate.  Flash-crowd and
retransmission benign cases pin the false-positive protections.
"""

import pytest

from scenarios import SYN_FLOOD_SCENARIOS, run_scenario


@pytest.mark.parametrize(
    "scenario", SYN_FLOOD_SCENARIOS, ids=[s.scenario_id for s in SYN_FLOOD_SCENARIOS]
)
def test_syn_flood_scenario(scenario):
    outcome = run_scenario(scenario)
    assert outcome["positive"] == scenario.characterized_positive, (
        f"{scenario.scenario_id} ({scenario.title}): expected characterized "
        f"outcome {scenario.characterized_positive}, got {outcome['positive']} "
        f"with {outcome['alert_count']} alert(s) -- {scenario.notes}"
    )
    if scenario.criterion == "confirmed" and outcome["positive"]:
        # run_scenario truncates displayed alerts to 5; the confirmed alert
        # for a 600-SYN flood appears well within that (at pending=500).
        assert outcome["has_confirmed"]
