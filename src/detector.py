"""Impossible-travel detector for sign-in logs.

Reads CSV sign-ins (timestamp,user,city,lat,lon,ip), computes the speed needed
to travel between consecutive successful sign-ins per user, and flags journeys
faster than a commercial flight - a classic sign of stolen credentials used
from another country (MITRE ATT&CK T1078 Valid Accounts). Defensive use only.
"""
import argparse, csv, json, math, sys
from collections import defaultdict
from datetime import datetime

def parse(ts): return datetime.fromisoformat(ts.replace("Z", "+00:00"))

def haversine_km(lat1, lon1, lat2, lon2):
    R = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dphi, dl = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * R * math.asin(math.sqrt(a))

def detect(rows, max_speed_kmh=900):
    by_user = defaultdict(list)
    for r in rows: by_user[r["user"]].append(r)
    findings = []
    for user, events in by_user.items():
        events.sort(key=lambda r: parse(r["timestamp"]))
        for prev, cur in zip(events, events[1:]):
            dist = haversine_km(float(prev["lat"]), float(prev["lon"]), float(cur["lat"]), float(cur["lon"]))
            hours = (parse(cur["timestamp"]) - parse(prev["timestamp"])).total_seconds() / 3600
            if dist < 100: continue
            speed = dist / hours if hours > 0 else float("inf")
            if speed > max_speed_kmh:
                findings.append({
                    "user": user, "from": prev["city"], "to": cur["city"],
                    "distance_km": round(dist), "hours": round(hours, 2),
                    "required_speed_kmh": round(speed) if speed != float("inf") else "instant",
                    "severity": "HIGH", "mitre": "T1078 Valid Accounts",
                    "action": "Verify with user (VPN use is a common false positive); if unconfirmed, revoke sessions, reset password, review sign-in risk"})
    return findings

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("log", help="CSV sign-in log")
    p.add_argument("--max-speed", type=float, default=900, help="km/h threshold (default 900, ~jet speed)")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    with open(a.log, newline="") as f: rows = list(csv.DictReader(f))
    findings = detect(rows, a.max_speed)
    if a.json: print(json.dumps(findings, indent=2))
    elif not findings: print("No impossible-travel patterns found.")
    else:
        for f in findings:
            print(f"[{f['severity']}] {f['user']}: {f['from']} -> {f['to']} "
                  f"({f['distance_km']} km in {f['hours']} h = {f['required_speed_kmh']} km/h) ({f['mitre']})")
            print(f"  -> {f['action']}")
    return 1 if findings else 0

if __name__ == "__main__":
    sys.exit(main())
