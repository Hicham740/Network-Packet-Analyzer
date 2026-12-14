"""Traffic-spike validation: labeled benign/attack scenarios (scenarios.py).

TS-B5 (gradual ramp) is pinned as a measured suspicious-level false
positive; TS-A5 (slow exfiltration step) as a known false negative at the
sensitivity floor.  Steady high volume (TS-B2) pins "the rule detects
change, not volume".
"""

import pytest

from scenarios import TRAFFIC_SPIKE_SCENARIOS, run_scenario


@pytest.mark.parametrize(
    "scenario",
    TRAFFIC_SPIKE_SCENARIOS,
    ids=[s.scenario_id for s in TRAFFIC_SPIKE_SCENARIOS],
)
def test_traffic_spike_scenario(scenario):
    outcome = run_scenario(scenario)
    assert outcome["positive"] == scenario.characterized_positive, (
        f"{scenario.scenario_id} ({scenario.title}): expected characterized "
        f"outcome {scenario.characterized_positive}, got {outcome['positive']} "
        f"with {outcome['alert_count']} alert(s) -- {scenario.notes}"
    )
    if scenario.criterion == "confirmed" and outcome["positive"]:
        assert outcome["has_confirmed"]
