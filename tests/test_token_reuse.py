import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from token_reuse import check_token_reuse

def test_same_token_two_countries_critical():
    f = check_token_reuse([
        {"token_id": "t1", "user": "a.lee", "country": "AU", "timestamp": "2026-12-30T09:00:00Z"},
        {"token_id": "t1", "user": "a.lee", "country": "DE", "timestamp": "2026-12-30T09:25:00Z"}])
    assert f and f[0]["severity"] == "CRITICAL" and f[0]["mitre"] == "T1550.001"

def test_same_country_not_flagged():
    assert check_token_reuse([
        {"token_id": "t1", "user": "a.lee", "country": "AU", "timestamp": "2026-12-30T09:00:00Z"},
        {"token_id": "t1", "user": "a.lee", "country": "AU", "timestamp": "2026-12-30T09:25:00Z"}]) == []

def test_slow_travel_not_flagged():
    assert check_token_reuse([
        {"token_id": "t1", "user": "a.lee", "country": "AU", "timestamp": "2026-12-30T09:00:00Z"},
        {"token_id": "t1", "user": "a.lee", "country": "DE", "timestamp": "2026-12-31T09:00:00Z"}]) == []
