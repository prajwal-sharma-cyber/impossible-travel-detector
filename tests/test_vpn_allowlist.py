import sys; sys.path.insert(0, "src")
from vpn_allowlist import detect_with_allowlist

ALLOWLIST = {"203.0.113.10": "Corporate VPN gateway (Singapore)"}

MELBOURNE = {"timestamp": "2026-12-22T09:00:00+11:00", "user": "u", "city": "Melbourne",
             "lat": "-37.8136", "lon": "144.9631", "ip": "198.51.100.11"}
SINGAPORE_VPN = {"timestamp": "2026-12-22T09:20:00+11:00", "user": "u", "city": "Singapore",
                 "lat": "1.3521", "lon": "103.8198", "ip": "203.0.113.10"}
FRANKFURT = {"timestamp": "2026-12-22T11:00:00+11:00", "user": "u", "city": "Frankfurt",
             "lat": "50.1109", "lon": "8.6821", "ip": "203.0.113.99"}


def test_vpn_pair_is_suppressed_not_flagged():
    findings, suppressed = detect_with_allowlist([MELBOURNE, SINGAPORE_VPN], ALLOWLIST)
    assert findings == []
    assert len(suppressed) == 1
    assert "Corporate VPN" in suppressed[0]["suppressed_reason"]


def test_unknown_ip_still_flagged():
    findings, suppressed = detect_with_allowlist([MELBOURNE, FRANKFURT], ALLOWLIST)
    assert len(findings) == 1 and suppressed == []


def test_empty_allowlist_behaves_like_plain_detector():
    findings, suppressed = detect_with_allowlist([MELBOURNE, SINGAPORE_VPN], {})
    assert len(findings) == 1 and suppressed == []


def test_real_flight_produces_nothing():
    sydney = {"timestamp": "2026-12-22T12:00:00+11:00", "user": "u", "city": "Sydney",
              "lat": "-33.8688", "lon": "151.2093", "ip": "198.51.100.12"}
    findings, suppressed = detect_with_allowlist([MELBOURNE, sydney], ALLOWLIST)
    assert findings == [] and suppressed == []
