# Session-token reuse across countries

`src/token_reuse.py` flags one token id used from two countries inside
120 minutes (CRITICAL within 30) — token theft/replay, MITRE T1550.001.
Response: revoke sessions, reset password, hunt where the token was stolen.

## How to access / run
```bash
git clone https://github.com/prajwal-sharma-cyber/impossible-travel-detector.git
cd impossible-travel-detector
python3 src/token_reuse.py
python3 -m pytest tests/test_token_reuse.py -q
```
Sample output: `CRITICAL a.lee AU -> DE in 25.0 min T1550.001`
