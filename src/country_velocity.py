"""Country-velocity check: many countries in a short window (offline).

Impossible travel compares pairs; this compares the whole day. Three or
more distinct sign-in countries in 24 hours is rarely one human, even with
a VPN — it suggests credential sharing, token replay or a compromised
account being tested from several places (MITRE T1078 Valid Accounts).
VPN-egress countries can be allowlisted so corporate egress does not page.
"""
import sys
from collections import defaultdict

def check_velocity(signins, window_hours=24, threshold=3, vpn_countries=()):
    by_user = defaultdict(list)
    for s in signins:
        if s["country"] not in vpn_countries:
            by_user[s["user"]].append(s)
    findings = []
    for user, events in sorted(by_user.items()):
        events.sort(key=lambda e: e["hour"])
        for i, start in enumerate(events):
            window = [e for e in events[i:] if e["hour"] - start["hour"] <= window_hours]
            countries = sorted({e["country"] for e in window})
            if len(countries) >= threshold:
                findings.append({"user": user, "countries": countries,
                                 "count": len(countries),
                                 "severity": "CRITICAL" if len(countries) >= 4 else "HIGH",
                                 "mitre": "T1078"})
                break
    return findings

SAMPLE = [{"user": "a.lee", "country": "AU", "hour": 0},
          {"user": "a.lee", "country": "SG", "hour": 5},
          {"user": "a.lee", "country": "DE", "hour": 11},
          {"user": "j.smith", "country": "AU", "hour": 0},
          {"user": "j.smith", "country": "NZ", "hour": 30}]

if __name__ == "__main__":
    hits = check_velocity(SAMPLE)
    if not hits:
        print("No country-velocity anomalies detected.")
    for f in hits:
        print(f"{f['severity']} {f['user']} signed in from {f['count']} countries "
              f"in 24h: {', '.join(f['countries'])} (MITRE {f['mitre']})")
