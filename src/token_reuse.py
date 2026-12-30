"""Session-token reuse across locations check (defensive, offline).

The same session/token id appearing from two countries in a short window
suggests token theft/replay (MITRE T1550.001 Application Access Token,
T1078 Valid Accounts). Input is exported sign-in records only.
"""
from datetime import datetime

def _ts(value):
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))

def check_token_reuse(records, window_minutes=120):
    by_token = {}
    for r in records:
        if r.get("token_id"):
            by_token.setdefault(r["token_id"], []).append(r)
    findings = []
    for token, uses in by_token.items():
        uses = sorted(uses, key=lambda r: _ts(r["timestamp"]))
        for first, second in zip(uses, uses[1:]):
            minutes = (_ts(second["timestamp"]) - _ts(first["timestamp"])).total_seconds() / 60
            if minutes <= window_minutes and first.get("country") != second.get("country"):
                findings.append({
                    "token_id": token, "user": second.get("user"),
                    "severity": "CRITICAL" if minutes <= 30 else "HIGH",
                    "from_country": first.get("country"), "to_country": second.get("country"),
                    "minutes_apart": round(minutes, 1), "mitre": "T1550.001",
                    "action": "revoke sessions, reset password, hunt token origin"})
    return findings

if __name__ == "__main__":
    demo = [{"token_id": "tok-1", "user": "a.lee", "country": "AU", "timestamp": "2026-12-30T09:00:00Z"},
            {"token_id": "tok-1", "user": "a.lee", "country": "DE", "timestamp": "2026-12-30T09:25:00Z"}]
    for f in check_token_reuse(demo):
        print(f["severity"], f["user"], f["from_country"], "->", f["to_country"],
              f"in {f['minutes_apart']} min", f["mitre"])
