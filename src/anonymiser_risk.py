"""Anonymiser / VPN-risk scoring for sign-in logs.

Impossible travel catches stolen credentials used from another country.
This companion check scores *how* the sign-in arrived: Tor exit nodes,
commercial VPNs and open proxies are how credential-stuffing and
account-takeover traffic usually shows up (MITRE ATT&CK T1090 Proxy,
T1078 Valid Accounts). Corporate VPN egress is explicitly low risk here —
pair this with the VPN allowlist so known egress ranges stay quiet.

Input rows: timestamp, user, city, ip, and network_type (one of
residential, corporate_vpn, commercial_vpn, proxy, tor, hosting, unknown).
A first-ever anonymised sign-in for a user scores higher than a repeat,
because a travelling employee who always uses a VPN is a known pattern.
Defensive analysis of your own sign-in logs only.
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict
from datetime import datetime

BASE_SCORE = {"tor": 70, "proxy": 50, "commercial_vpn": 40, "hosting": 35,
              "unknown": 15, "corporate_vpn": 5, "residential": 0}
FIRST_SEEN_BONUS = 20


def _parse(ts):
    return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))


def score_signins(rows):
    """Return findings (score >= 40) worst-first, tracking per-user history."""
    by_user = defaultdict(list)
    for row in rows:
        by_user[row["user"]].append(row)
    findings = []
    for user, events in by_user.items():
        events.sort(key=lambda x: _parse(x["timestamp"]))
        seen_anonymised = False
        for e in events:
            network = str(e.get("network_type", "unknown")).lower()
            base = BASE_SCORE.get(network, BASE_SCORE["unknown"])
            anonymised = network in ("tor", "proxy", "commercial_vpn")
            score = base + (FIRST_SEEN_BONUS if anonymised and not seen_anonymised else 0)
            if anonymised:
                seen_anonymised = True
            if score < 40:
                continue
            findings.append({
                "user": user, "timestamp": e["timestamp"], "city": e.get("city", ""),
                "ip": e.get("ip", ""), "network_type": network, "score": min(100, score),
                "severity": "CRITICAL" if score >= 80 else "HIGH" if score >= 55 else "MEDIUM",
                "first_anonymised_signin": bool(anonymised and score > base),
                "mitre": "T1090",
            })
    findings.sort(key=lambda f: f["score"], reverse=True)
    return findings


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Score sign-ins arriving via Tor/VPN/proxy networks.")
    p.add_argument("csv", help="CSV with timestamp,user,city,ip,network_type")
    args = p.parse_args(argv)
    with open(args.csv, newline="") as fh:
        rows = list(csv.DictReader(fh))
    findings = score_signins(rows)
    for f in findings:
        print(json.dumps(f))
    return 1 if any(f["severity"] in ("HIGH", "CRITICAL") for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
