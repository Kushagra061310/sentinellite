# Synthetic login logs (SIMULATED data, not real users)

Output: CSV with a header row, 500-1000 rows, sorted by time, fixed random seed.

Columns:
- timestamp: ISO 8601 UTC, e.g. 2027-01-05T09:14:03Z
- username: fake names, e.g. user01
- src_ip: only 198.51.100.x or 203.0.113.x (documentation ranges)
- result: success or failure
- scenario: ground truth, for evaluation only

Scenario values (every row has one):
- normal: ordinary logins
- normal_typo: a real user mistypes a few times, then gets in
- brute_force: many password guesses on one account from one IP (ATT&CK T1110.001)
- brute_force_success: the same, ending in a successful login
- password_spray: one IP tries a few passwords on many accounts (T1110.003)
- distributed: many IPs target one account

Vary speed and attempt counts, including some slow attacks.
Most rows should be normal.