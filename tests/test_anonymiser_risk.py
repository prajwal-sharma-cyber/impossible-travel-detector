import sys; sys.path.insert(0, "src")
from anonymiser_risk import score_signins

def row(ts, network, user="u1"):
    return {"timestamp": ts, "user": user, "city": "Melbourne",
            "ip": "203.0.113.9", "network_type": network}

def test_residential_and_corporate_vpn_are_quiet():
    rows = [row("2026-12-28T09:00:00+11:00", "residential"),
            row("2026-12-28T10:00:00+11:00", "corporate_vpn")]
    assert score_signins(rows) == []

def test_first_tor_signin_is_critical():
    f = score_signins([row("2026-12-28T03:00:00+11:00", "tor")])
    assert f[0]["severity"] == "CRITICAL" and f[0]["first_anonymised_signin"]
    assert f[0]["mitre"] == "T1090"

def test_repeat_vpn_user_scores_lower_than_first_seen():
    rows = [row("2026-12-27T09:00:00+11:00", "commercial_vpn"),
            row("2026-12-28T09:00:00+11:00", "commercial_vpn")]
    f = score_signins(rows)
    assert f[0]["score"] == 60 and f[1]["score"] == 40
    assert not f[1]["first_anonymised_signin"]

def test_unknown_network_type_not_treated_as_safe_or_hostile():
    assert score_signins([row("2026-12-28T09:00:00+11:00", "satellite")]) == []

def test_users_have_separate_baselines():
    rows = [row("2026-12-28T09:00:00+11:00", "commercial_vpn", user="alice"),
            row("2026-12-28T09:05:00+11:00", "commercial_vpn", user="bob")]
    f = score_signins(rows)
    assert all(x["first_anonymised_signin"] for x in f) and len(f) == 2
