"""Port-scan validation: labeled benign/attack scenarios (scenarios.py).

Each test asserts the *characterized* current behaviour.  For most
scenarios that equals the ideal; PS-A5 (slow stealth scan) is pinned as a
known false negative -- see scenarios.py notes and VALIDATION_REPORT.md.
Metrics are computed by run_metrics.py, not by these assertions.
"""

import pytest

from scenarios import PORT_SCAN_SCENARIOS, run_scenario


@pytest.mark.parametrize(
    "scenario", PORT_SCAN_SCENARIOS, ids=[s.scenario_id for s in PORT_SCAN_SCENARIOS]
)
def test_port_scan_scenario(scenario):
    outcome = run_scenario(scenario)
    assert outcome["positive"] == scenario.characterized_positive, (
        f"{scenario.scenario_id} ({scenario.title}): expected characterized "
        f"outcome {scenario.characterized_positive}, got {outcome['positive']} "
        f"with {outcome['alert_count']} alert(s) -- {scenario.notes}"
    )
    if scenario.criterion == "confirmed" and outcome["positive"]:
        assert outcome["has_confirmed"]
