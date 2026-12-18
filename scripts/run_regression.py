#!/usr/bin/env python3
"""Regression test harness for Wazuh WIDS Capstone (Option 1).
Feeds all lines from a TSV test corpus through wazuh-logtest and checks
expected rule IDs (or no_alert) for every line.
"""
import argparse
import csv
import re
import subprocess
import sys


def run_logtest(lines):
    payload = "\n".join(lines) + "\n"
    proc = subprocess.run(
        ["sudo", "/var/ossec/bin/wazuh-logtest"],
        input=payload,
        text=True,
        capture_output=True,
        check=True,
    )
    combined = proc.stdout + "\n" + proc.stderr
    blocks = re.split(r"\*\*Phase 1: Completed pre-decoding\.", combined)[1:]
    results = []
    for blk in blocks:
        alerted = "**Alert to be generated." in blk
        id_m = re.search(r"\n\s+id:\s+'(\d+)'", blk)
        lvl_m = re.search(r"\n\s+level:\s+'(\d+)'", blk)
        rule_id = id_m.group(1) if (alerted and id_m) else "no_alert"
        level = lvl_m.group(1) if (alerted and lvl_m) else "-"
        results.append((rule_id, level))
    return results


def main():
    p = argparse.ArgumentParser(description="Run Wazuh WIDS regression corpus")
    p.add_argument(
        "--corpus",
        default="/home/wazuh-user/wids-capstone/tests/wids_corpus.tsv",
        help="Path to TSV test corpus",
    )
    p.add_argument("--label", default="RUN", help="Label for the report header")
    args = p.parse_args()

    with open(args.corpus, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh, delimiter="\t"))

    actuals = run_logtest([r["log_line"] for r in rows])
    if len(actuals) != len(rows):
        print(
            f"ERROR: expected {len(rows)} logtest blocks, got {len(actuals)}",
            file=sys.stderr,
        )
        sys.exit(2)

    passed = failed = fp = fn = wrong_rule = 0
    print(f"=== WIDS REGRESSION REPORT: {args.label} ({len(rows)} test cases) ===")
    print(f"{'STATUS':<6} {'ID':<4} {'CATEGORY':<22} {'EXPECTED':<10} {'ACTUAL':<10} {'LVL':<4} DESCRIPTION")
    print("-" * 105)
    for row, (act_rule, act_lvl) in zip(rows, actuals):
        exp = row["expected_rule"].strip()
        ok = act_rule == exp
        if ok:
            passed += 1
            status = "PASS"
        else:
            failed += 1
            status = "FAIL"
            if exp == "no_alert" and act_rule != "no_alert":
                fp += 1
            elif exp != "no_alert" and act_rule == "no_alert":
                fn += 1
            else:
                wrong_rule += 1
        print(
            f"{status:<6} {row['test_id']:<4} {row['category']:<22} "
            f"{exp:<10} {act_rule:<10} {act_lvl:<4} {row['description']}"
        )

    print("-" * 105)
    print(
        f"SUMMARY [{args.label}]: Total={len(rows)} | PASS={passed} | FAIL={failed} "
        f"| FalsePositives={fp} | FalseNegatives={fn} | WrongRule={wrong_rule} "
        f"| PassRate={passed / len(rows) * 100:.1f}%"
    )
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
