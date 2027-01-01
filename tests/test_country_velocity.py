import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from country_velocity import check_velocity, SAMPLE

def test_three_countries_in_24h_flagged():
    hits = check_velocity(SAMPLE)
    assert len(hits) == 1 and hits[0]["user"] == "a.lee" and hits[0]["count"] == 3

def test_spread_over_days_not_flagged():
    data = [{"user": "j", "country": c, "hour": h}
            for c, h in [("AU", 0), ("NZ", 30), ("SG", 60)]]
    assert check_velocity(data) == []

def test_vpn_country_allowlisted():
    data = [{"user": "j", "country": c, "hour": h}
            for c, h in [("AU", 0), ("US", 2), ("NZ", 9)]]
    assert check_velocity(data, vpn_countries=("US",)) == []

def test_four_countries_critical():
    data = [{"user": "j", "country": c, "hour": h}
            for c, h in [("AU", 0), ("SG", 3), ("DE", 6), ("BR", 9)]]
    assert check_velocity(data)[0]["severity"] == "CRITICAL"
