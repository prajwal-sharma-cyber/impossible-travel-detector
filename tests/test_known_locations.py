import sys; sys.path.insert(0, "src")
from known_locations import detect_new_locations


def row(ts, city, user="u1"):
    return {"timestamp": ts, "user": user, "city": city,
            "lat": "0", "lon": "0", "ip": "203.0.113.9"}


BASELINE = [row("2026-12-20T09:00:00+11:00", "Melbourne"),
            row("2026-12-21T09:05:00+11:00", "Melbourne"),
            row("2026-12-22T09:02:00+11:00", "Melbourne")]


def test_known_city_only_is_clean():
    assert detect_new_locations(BASELINE) == []


def test_first_seen_city_flagged_medium_in_daytime():
    f = detect_new_locations(BASELINE + [row("2026-12-23T14:00:00+11:00", "Sydney")])
    assert len(f) == 1 and f[0]["severity"] == "MEDIUM"
    assert f[0]["new_city"] == "Sydney" and f[0]["known_cities"] == ["Melbourne"]


def test_first_seen_city_in_small_hours_is_high():
    f = detect_new_locations(BASELINE + [row("2026-12-23T03:12:00+11:00", "Frankfurt")])
    assert f[0]["severity"] == "HIGH"


def test_new_city_alerts_once_not_every_sign_in():
    rows = BASELINE + [row("2026-12-23T14:00:00+11:00", "Sydney"),
                       row("2026-12-23T18:00:00+11:00", "Sydney"),
                       row("2026-12-24T09:00:00+11:00", "Sydney")]
    assert len(detect_new_locations(rows)) == 1


def test_no_baseline_yet_is_not_flagged():
    # A brand-new account has no "known" city, so nothing can be "new".
    rows = [row("2026-12-20T03:00:00+11:00", "Perth")]
    assert detect_new_locations(rows) == []
