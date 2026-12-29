"""Writes SIMULATED login logs. No real users or addresses."""
import csv
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).parent / "sample" / "login_logs.csv"
rng = random.Random(42)
START = datetime(2027, 1, 5, tzinfo=timezone.utc)
USERS = [f"user{i:02d}" for i in range(1, 41)]
HOME = {u: f"198.51.100.{i}" for i, u in enumerate(USERS, 10)}
rows = []


def add(t, user, ip, result, scenario):
    rows.append([t.strftime("%Y-%m-%dT%H:%M:%SZ"), user, ip, result, scenario])


def when():
    return START + timedelta(seconds=rng.randrange(7 * 24 * 3600))


def attacker():
    return f"203.0.113.{rng.randrange(1, 255)}"


# ordinary logins
for _ in range(600):
    u = rng.choice(USERS)
    add(when(), u, HOME[u], "success", "normal")

# real users mistyping, then getting in
for _ in range(25):
    u, t = rng.choice(USERS), when()
    for _ in range(rng.randint(1, 4)):
        add(t, u, HOME[u], "failure", "normal_typo")
        t += timedelta(seconds=rng.randint(5, 40))
    add(t, u, HOME[u], "success", "normal_typo")


def guess(scenario, succeeds, gap):
    u, ip, t = rng.choice(USERS), attacker(), when()
    for _ in range(rng.randint(6, 30)):
        add(t, u, ip, "failure", scenario)
        t += timedelta(seconds=rng.randint(*gap))
    if succeeds:
        add(t, u, ip, "success", scenario)


# fast, medium and slow guessing
for gap in [(1, 5), (1, 5), (10, 60), (10, 60), (600, 1800)]:
    guess("brute_force", False, gap)
for gap in [(1, 5), (30, 120)]:
    guess("brute_force_success", True, gap)

# one IP, few tries on many accounts
for gap in [(2, 10), (30, 90), (600, 1200)]:
    ip, t = attacker(), when()
    for u in rng.sample(USERS, rng.randint(8, 20)):
        for _ in range(rng.randint(1, 2)):
            add(t, u, ip, "failure", "password_spray")
            t += timedelta(seconds=rng.randint(*gap))

# many IPs, one account
for gap in [(5, 30), (300, 900)]:
    u, t = rng.choice(USERS), when()
    for _ in range(rng.randint(10, 20)):
        add(t, u, attacker(), "failure", "distributed")
        t += timedelta(seconds=rng.randint(*gap))

rows.sort()
OUT.parent.mkdir(exist_ok=True)
with open(OUT, "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["timestamp", "username", "src_ip", "result", "scenario"])
    w.writerows(rows)

counts = {}
for r in rows:
    counts[r[4]] = counts.get(r[4], 0) + 1
print("SIMULATED rows:", len(rows))
for name, n in sorted(counts.items()):
    print(f"  {name}: {n}")