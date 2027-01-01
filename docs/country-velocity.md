# Country-velocity check (T1078)

`src/country_velocity.py` looks at the whole day instead of sign-in pairs:
3+ distinct sign-in countries within 24 hours is HIGH, 4+ is CRITICAL.
That pattern usually means credential sharing, token replay, or an account
being tested from several places. Corporate VPN egress countries can be
allowlisted (`vpn_countries`) so known egress does not page the SOC.

How to access / run:

```bash
git clone https://github.com/prajwal-sharma-cyber/impossible-travel-detector.git
cd impossible-travel-detector
python3 src/country_velocity.py
python3 -m pytest tests/test_country_velocity.py
```

Sample output:
`HIGH a.lee signed in from 3 countries in 24h: AU, DE, SG (MITRE T1078)`

Pair with the pair-wise impossible-travel check, token-reuse check and MFA
result before declaring compromise; check for shared/service accounts and
travel first. Sample users are fictional.
