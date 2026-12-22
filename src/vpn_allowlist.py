"""VPN-egress allowlist for the impossible-travel detector.

The number one false positive in impossible-travel detection is the
corporate VPN: a user signs in from Melbourne, connects to a VPN gateway in
Singapore, and suddenly "travels" 6,000 km in a minute. Analysts who get
paged for that every day stop trusting the alert.

This module lets a SOC maintain a small allowlist of known VPN/proxy egress
IPs (with a label saying whose they are). Sign-in pairs where either side
comes from an allowlisted IP are reported separately as *suppressed* -
visible for audit, but not raised as findings.

Allowlist format (CSV, header required)::

    ip,label
    203.0.113.10,Corporate VPN gateway (Singapore)

Usage:
    python src/vpn_allowlist.py data/sample_signins_vpn.csv data/vpn_allowlist.csv
    python src/vpn_allowlist.py data/sample_signins_vpn.csv data/vpn_allowlist.csv --json

Defensive use only: analyse sign-in logs you are authorised to review.
"""
import argparse
import csv
import json
import sys
from collections import defaultdict

from detector import detect, haversine_km, parse


def load_allowlist(path):
    """Read an allowlist CSV into an {ip: label} dict."""
    with open(path, newline="") as f:
        return {row["ip"].strip(): row.get("label", "").strip()
                for row in csv.DictReader(f) if row.get("ip")}


def detect_with_allowlist(rows, allowlist, max_speed_kmh=900):
    """Run impossible-travel detection, splitting out allowlisted pairs.

    Returns ``(findings, suppressed)``. A pair is suppressed when either
    sign-in came from an allowlisted IP; the suppressed entry records which
    IP matched and its label so the decision stays auditable.
    """
    by_user = defaultdict(list)
    for row in rows:
        by_user[row["user"]].append(row)

    findings, suppressed = [], []
    for user, events in by_user.items():
        events.sort(key=lambda r: parse(r["timestamp"]))
        for prev, cur in zip(events, events[1:]):
            pair_findings = detect([prev, cur], max_speed_kmh)
            if not pair_findings:
                continue
            matched = next((r for r in (prev, cur) if r["ip"] in allowlist), None)
            if matched is None:
                findings.extend(pair_findings)
            else:
                entry = dict(pair_findings[0])
                entry["suppressed_reason"] = (
                    f"{matched['ip']} is allowlisted: {allowlist[matched['ip']]}")
                suppressed.append(entry)
    return findings, suppressed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", help="CSV sign-in log")
    parser.add_argument("allowlist", help="CSV allowlist (ip,label)")
    parser.add_argument("--max-speed", type=float, default=900,
                        help="km/h threshold (default 900, ~jet speed)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    with open(args.log, newline="") as f:
        rows = list(csv.DictReader(f))
    findings, suppressed = detect_with_allowlist(
        rows, load_allowlist(args.allowlist), args.max_speed)

    if args.json:
        print(json.dumps({"findings": findings, "suppressed": suppressed}, indent=2))
    else:
        for f in findings:
            print(f"[{f['severity']}] {f['user']}: {f['from']} -> {f['to']} "
                  f"({f['distance_km']} km in {f['hours']} h = "
                  f"{f['required_speed_kmh']} km/h) ({f['mitre']})")
            print(f"  -> {f['action']}")
        for s in suppressed:
            print(f"[SUPPRESSED] {s['user']}: {s['from']} -> {s['to']} "
                  f"({s['suppressed_reason']})")
        if not findings and not suppressed:
            print("No impossible-travel patterns found.")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
