# Impossible travel: false-positive guide

Before declaring compromise, check:

1. **VPN / proxy egress** — corporate VPN exit nodes in another country are the most common cause.
2. **Shared or service accounts** — multiple humans/systems using one identity.
3. **Mobile carrier routing** — IP geolocation can place a phone in the wrong city.
4. **Clock/timezone errors** in the source log.

## Confirming a true positive
- MFA result and device compliance differ between the two sign-ins.
- Sign-in risk (e.g. Entra ID Protection) is medium/high.
- User confirms they were not travelling and did not use a VPN.

## Response
Revoke sessions, reset password, review mailbox rules and recent file access, then hunt for the source IP across other accounts.
