# Cutting VPN false positives with an egress allowlist

Impossible travel (MITRE ATT&CK **T1078 Valid Accounts**) is a strong signal
for stolen credentials — until the corporate VPN gets involved. A user who
signs in from Melbourne and then connects through a Singapore VPN gateway
appears to travel roughly 6,000 km in minutes. If analysts are paged for
that daily, they start ignoring the alert, and the real Frankfurt sign-in
gets ignored too.

## How it works

`src/vpn_allowlist.py` wraps the main detector with a small CSV allowlist of
known VPN/proxy egress IPs:

```csv
ip,label
203.0.113.10,Corporate VPN gateway (Singapore)
```

```bash
python src/vpn_allowlist.py data/sample_signins_vpn.csv data/vpn_allowlist.csv
```

Output for the sample data:

```text
[HIGH] ceo.office: Melbourne -> Frankfurt (16321 km in 2.42 h = 6754 km/h) (T1078 Valid Accounts)
  -> Verify with user (VPN use is a common false positive); if unconfirmed, revoke sessions, reset password, review sign-in risk
[SUPPRESSED] j.smith: Melbourne -> Singapore (203.0.113.10 is allowlisted: Corporate VPN gateway (Singapore))
```

Suppressed pairs are **reported, not silently dropped**. That matters for
two reasons:

1. **Audit** — if an allowlist entry is ever wrong, the suppressed list
   shows exactly which alerts it swallowed.
2. **Abuse** — an attacker who learns a gateway IP is trusted still has to
   route through it, but a sudden rise in suppressed volume for one user is
   itself worth a look.

## Keeping the allowlist honest

- Only add egress IPs you operate or contractually control. Never allowlist
  a consumer VPN range "because staff use it" — anyone can buy the same
  exit node.
- Record a label and review the list when VPN providers or gateways change.
  Stale entries are silent blind spots.
- Prefer provider-published egress ranges over single IPs where your IdP
  supports it, and mirror the same list in your conditional-access policy
  so detection and prevention agree.
- Keep the plain detector as the fallback: with an empty allowlist this
  module behaves exactly like `detector.py`.
