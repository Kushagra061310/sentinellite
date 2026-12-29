"""Scores the frozen rules on SIMULATED logs. Only this script reads 'scenario'."""
import csv

import rules

with open(rules.LOGS, newline="") as f:
    rows = list(csv.DictReader(f))


def episode(r):
    """Which attack a row belongs to (None for normal traffic)."""
    s = r["scenario"]
    if s.startswith("normal"):
        return None
    if s == "password_spray":
        return (s, r["src_ip"])
    if s == "distributed":
        return (s, r["username"])
    return (s, r["src_ip"], r["username"])


truth = {(r["timestamp"], r["username"], r["src_ip"]): episode(r) for r in rows}
fired, false_alarms = {}, []
for a in rules.detect(rows):
    ep = truth[a["timestamp"], a["username"], a["src_ip"]]
    if ep is None:
        false_alarms.append(a)
    else:
        fired.setdefault(ep, set()).add(a["rule"])

episodes = {episode(r) for r in rows} - {None}
print("SIMULATED data; generator and rules share one author, so not a blind test.")
for s in sorted({e[0] for e in episodes}):
    mine = [e for e in episodes if e[0] == s]
    print(f"{s}: detected {sum(e in fired for e in mine)} of {len(mine)}")
    for e in mine:
        attempts = [r["timestamp"] for r in rows if episode(r) == e]
        print(f"    {len(attempts):2} rows, {min(attempts)} to {max(attempts)} -> "
              f"{', '.join(sorted(fired.get(e, []))) or 'MISSED'}")
print("False alarms on normal traffic:", len(false_alarms))