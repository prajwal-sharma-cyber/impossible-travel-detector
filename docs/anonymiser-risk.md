# Anonymiser / VPN-risk scoring

`src/anonymiser_risk.py` scores the network a sign-in arrived from:
Tor (70), open proxy (50), commercial VPN (40), hosting/datacentre (35),
unknown (15), corporate VPN (5), residential (0). A user's **first-ever**
anonymised sign-in gets +20 — a repeat VPN traveller is a known pattern, a
first-time Tor sign-in at 3am is not. Findings start at score 40.

```bash
python3 src/anonymiser_risk.py data/sample_anonymiser.csv
```

Sample output:

```json
{"user": "b.user", "network_type": "tor", "score": 90, "severity": "CRITICAL", "first_anonymised_signin": true, "mitre": "T1090"}
```

MITRE ATT&CK: T1090 Proxy, T1078 Valid Accounts. Pair with the VPN
allowlist (`docs/vpn-allowlist.md`) so approved corporate egress stays
quiet, and with impossible-travel findings for the full picture: anonymised
*and* impossibly far away is a page-the-on-call combination. All sample
data is synthetic (documentation-range IPs).
