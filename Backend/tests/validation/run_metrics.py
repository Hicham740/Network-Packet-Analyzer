"""Run all validation scenarios and print actual detection metrics.

Usage (from the project root):
    Backend/venv/bin/python Backend/tests/validation/run_metrics.py

Prints every scenario's actual outcome plus per-rule and overall
TP/FP/TN/FN, precision, recall and F1 -- every number measured from the
current engine, never invented.  VALIDATION_REPORT.md is written from
this output.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # this folder (packet_builders, scenarios)
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # Backend/ (detection package)

from scenarios import ALL_SCENARIOS, compute_metrics, run_scenario  # noqa: E402


def main():
    print("=== Per-scenario outcomes (actual engine behaviour) ===")
    mismatches = []
    for scenario in ALL_SCENARIOS:
        row = run_scenario(scenario)
        status = "OK " if row["positive"] == scenario.characterized_positive else "MISMATCH"
        if status == "MISMATCH":
            mismatches.append(scenario.scenario_id)
        print(
            f"{status} {scenario.scenario_id:<7} {scenario.kind:<6} "
            f"ideal={scenario.ideal_positive!s:<5} actual={row['positive']!s:<5} "
            f"alerts={row['alert_count']}  {scenario.title}"
        )
    if mismatches:
        print(f"\nCharacterization drift in: {mismatches} (update scenarios.py characterized_positive)")

    print("\n=== Metrics per rule ===")
    for rule in ["port_scan", "syn_flood", "arp_spoofing", "traffic_spike"]:
        m = compute_metrics(rule)
        print(
            f"{rule:<15} TP={m['tp']} FP={m['fp']} TN={m['tn']} FN={m['fn']} "
            f"P={m['precision']:.4f} R={m['recall']:.4f} F1={m['f1']:.4f}"
        )

    overall = compute_metrics()
    print("\n=== Overall (micro-average over all scenarios) ===")
    print(
        f"TP={overall['tp']} FP={overall['fp']} TN={overall['tn']} FN={overall['fn']} "
        f"P={overall['precision']:.4f} R={overall['recall']:.4f} F1={overall['f1']:.4f}"
    )
    print("\n=== JSON ===")
    print(json.dumps({r: compute_metrics(r) for r in ["port_scan", "syn_flood", "arp_spoofing", "traffic_spike"]}, indent=1, default=str))
    print(json.dumps({k: overall[k] for k in ["tp", "fp", "tn", "fn", "precision", "recall", "f1"]}, indent=1))


if __name__ == "__main__":
    main()
