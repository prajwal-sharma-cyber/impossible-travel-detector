# Impossible Travel Detector

![python](https://img.shields.io/badge/python-3.10%2B-blue) ![license](https://img.shields.io/badge/license-MIT-green)

Flags **impossible travel** in sign-in logs: the same account signing in from Melbourne and Frankfurt two hours apart. Nobody flies that fast — it's usually stolen credentials being used overseas (MITRE ATT&CK **T1078 Valid Accounts**), or occasionally a VPN false positive an analyst should verify.

## How to access this project

**Who it's for:** SOC/identity analysts checking stolen-credential sign-ins (ATT&CK T1078), and learners studying identity detection.

**You need:** Python 3.10+; standard library only (pytest only for tests).

1. Open the repository on GitHub and read this README top to bottom — the sample output below shows what you should see.
2. Clone it and run the included synthetic sample (no real data needed):

```bash
git clone https://github.com/prajwal-sharma-cyber/impossible-travel-detector.git
cd impossible-travel-detector
python src/detector.py data/sample_signins.csv
```

3. Compare your terminal output with **Sample output** below, then explore the linked `docs/` guides and run the tests (`python -m pytest -q` where tests are included).

## How it works
- Reads a CSV sign-in log (`timestamp,user,city,lat,lon,ip`) — synthetic sample included
- Haversine distance between consecutive sign-ins per user ÷ elapsed time = required speed
- Flags anything above **900 km/h** (faster than a commercial jet); threshold configurable
- Ignores short hops (<100 km) to cut noise; JSON mode and exit code 1 on findings
- Standard library only; pytest tests

## Quick start
```bash
git clone https://github.com/prajwal-sharma-cyber/impossible-travel-detector.git
cd impossible-travel-detector
python src/detector.py data/sample_signins.csv
python src/detector.py data/sample_signins.csv --max-speed 800 --json
python -m pytest -q
```

## Sample output
```text
[HIGH] ceo.office: Melbourne -> Frankfurt (16321 km in 2.5 h = 6529 km/h) (T1078 Valid Accounts)
  -> Verify with user (VPN use is a common false positive); if unconfirmed, revoke sessions, reset password, review sign-in risk
```

## VPN false positives

`src/vpn_allowlist.py` wraps the detector with a CSV allowlist of known
corporate VPN egress IPs, so a Melbourne sign-in followed by a Singapore VPN
gateway no longer pages anyone. Suppressed pairs are still reported with the
reason, never silently dropped. See [`docs/vpn-allowlist.md`](docs/vpn-allowlist.md).

```bash
python src/vpn_allowlist.py data/sample_signins_vpn.csv data/vpn_allowlist.csv
```

## First-seen locations

`src/known_locations.py` catches what the speed check cannot: a single
sign-in from a city the user has never used before, once they have an
established baseline. It alerts once per new city (MEDIUM, or HIGH in
the small hours), so a genuine trip is one ticket, not twenty. See
[`docs/known-locations.md`](docs/known-locations.md).

```bash
python src/known_locations.py data/sample_known_locations.csv
```

## Anonymiser / VPN-risk scoring

Score sign-ins arriving via Tor, proxies or commercial VPNs (first-ever
anonymised sign-in scores higher; corporate VPN stays quiet, MITRE T1090):

```bash
python3 src/anonymiser_risk.py data/sample_anonymiser.csv
```

Sample output:

```json
{"user": "b.user", "network_type": "tor", "score": 90, "severity": "CRITICAL", "first_anonymised_signin": true, "mitre": "T1090"}
```

See [docs/anonymiser-risk.md](docs/anonymiser-risk.md).

## Analyst notes
Always check VPN/proxy egress and shared/service accounts before declaring compromise. Correlate with MFA result, device compliance and sign-in risk score (e.g. Entra ID Protection) for a confident verdict.

## Skills demonstrated
Identity threat detection · geospatial maths · log analysis · ATT&CK mapping · Python testing

## Author
Prajwal Sharma — Master of Computing (Cyber Security), Southern Cross University (2026) · Melbourne, Australia · [LinkedIn](https://www.linkedin.com/in/prajwal-sharma-503435175)

## Session-token reuse check (new)
`src/token_reuse.py` flags the same token id used from two countries
within 120 minutes (MITRE T1550.001). Run `python3 src/token_reuse.py`.
See [docs/token-reuse.md](docs/token-reuse.md).

## Country-velocity check (new)
`src/country_velocity.py` flags 3+ sign-in countries in 24 hours (4+ =
CRITICAL, MITRE T1078), with a VPN-egress allowlist. Run
`python3 src/country_velocity.py`. See
[docs/country-velocity.md](docs/country-velocity.md).
