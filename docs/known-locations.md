# First-seen locations

Impossible travel needs two sign-ins that are too far apart in time.
This check needs only one: the first sign-in from a city the user has
never used before, once they have an established baseline. It is the
same idea as the "new sign-in location" emails from Google and
Microsoft, and it catches slow, careful credential use that stays
under the speed threshold.

## How it decides

1. Sign-ins are replayed in time order per user.
2. A city seen at least twice (tune with `--min-known`) joins the
   user's baseline. Until a baseline exists, nothing is flagged - a
   new account has no "usual" yet.
3. The first sign-in from a non-baseline city alerts once
   (**MEDIUM**, or **HIGH** between 00:00 and 05:59 local). Repeat
   sign-ins from that city do not re-alert, so a genuine trip is one
   ticket, not twenty.

## Run it

```bash
python src/known_locations.py data/sample_known_locations.csv
python src/known_locations.py data/sample_known_locations.csv --min-known 3 --json
```

In the sample, `a.nguyen` (baseline: Melbourne) signing in from
Frankfurt at 03:12 is HIGH, while `m.lee` appearing in Brisbane at
14:20 is a MEDIUM to verify - plausibly a work trip.

## Analyst notes

- Check the VPN allowlist first (`docs/vpn-allowlist.md`): a corporate
  gateway in a new city looks exactly like this.
- Correlate with device compliance and MFA result. New city + known
  compliant device + approved MFA is usually travel; new city +
  unknown device is a password reset.
- City-level GeoIP is approximate (mobile carriers often egress in
  another city), which is why this is MEDIUM by default rather than a
  paging alert.
