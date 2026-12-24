"""First-seen location detection for sign-in logs.

Impossible travel catches sign-ins that are too *fast*; this companion
check catches sign-ins that are simply *new*. Once a user has an
established baseline (a city seen at least --min-known times), the
first sign-in from a city they have never used before is flagged --
the classic "sign-in from a country you have never visited" alert
behind MITRE ATT&CK T1078 Valid Accounts.

Only the first appearance of each new city is flagged, so a genuine
trip alerts once instead of on every sign-in. A new city in the small
hours (00:00-05:59 local) is HIGH rather than MEDIUM: people rarely
start using a new city at 3am, but stolen credentials do.

Rows are timestamp,user,city,lat,lon,ip (lat/lon unused here); an
optional country column is included in the finding when present.
Timestamps must carry a UTC offset. Standard library only.
"""

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime


def _parse(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def detect_new_locations(rows, min_known=2):
    """Flag each user's first sign-in from a city outside their baseline."""
    ordered = sorted(rows, key=lambda r: _parse(r["timestamp"]))
    counts = defaultdict(Counter)   # user -> city -> sign-ins seen
    flagged = defaultdict(set)      # user -> new cities already alerted
    findings = []

    for row in ordered:
        user, city = row["user"], row["city"]
        moment = _parse(row["timestamp"])
        baseline = {c for c, n in counts[user].items() if n >= min_known}
        if baseline and city not in baseline and city not in flagged[user]:
            flagged[user].add(city)
            small_hours = moment.hour < 6
            findings.append({
                "user": user,
                "severity": "HIGH" if small_hours else "MEDIUM",
                "new_city": city,
                "country": row.get("country", ""),
                "known_cities": sorted(baseline),
                "timestamp": row["timestamp"],
                "ip": row.get("ip", ""),
                "technique": "T1078 Valid Accounts",
                "action": ("Verify travel/VPN use with the user; if "
                           "unconfirmed, revoke sessions and reset password"),
            })
        counts[user][city] += 1
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("csv_file", help="sign-in CSV: timestamp,user,city,lat,lon,ip")
    parser.add_argument("--min-known", type=int, default=2,
                        help="sign-ins before a city counts as known (default 2)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    with open(args.csv_file, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    findings = detect_new_locations(rows, args.min_known)

    if args.json:
        print(json.dumps(findings, indent=2))
    elif not findings:
        print("No first-seen locations found.")
    for f in findings:
        where = f["new_city"] + (f", {f['country']}" if f["country"] else "")
        print(f"[{f['severity']}] {f['user']}: first sign-in from {where} "
              f"at {f['timestamp']} from {f['ip']} "
              f"(known: {', '.join(f['known_cities'])}) ({f['technique']})")
        print(f"  -> {f['action']}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
