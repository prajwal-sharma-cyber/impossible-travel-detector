import sys; sys.path.insert(0, "src")
from detector import detect, haversine_km

def test_melbourne_sydney_distance():
    assert 650 < haversine_km(-37.8136, 144.9631, -33.8688, 151.2093) < 800

def test_impossible_flagged():
    rows = [
        {"timestamp":"2026-12-20T09:00:00+11:00","user":"u","city":"Melbourne","lat":"-37.8136","lon":"144.9631","ip":"1.1.1.1"},
        {"timestamp":"2026-12-20T11:00:00+11:00","user":"u","city":"Frankfurt","lat":"50.1109","lon":"8.6821","ip":"2.2.2.2"}]
    assert len(detect(rows)) == 1

def test_real_flight_clean():
    rows = [
        {"timestamp":"2026-12-20T09:00:00+11:00","user":"u","city":"Melbourne","lat":"-37.8136","lon":"144.9631","ip":"1.1.1.1"},
        {"timestamp":"2026-12-20T11:00:00+11:00","user":"u","city":"Sydney","lat":"-33.8688","lon":"151.2093","ip":"1.1.1.2"}]
    assert detect(rows) == []
