"""Rule-based login-attack detection. Never reads the 'scenario' (ground truth) column."""
import csv
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

LOGS = Path(__file__).parent / "sample" / "login_logs.csv"
SHORT = timedelta(minutes=10)
LONG = timedelta(hours=1)
LIMIT = 5  # chosen before evaluation; not tuned on results


def recent(queue, now, window):
    while queue and now - queue[0][0] > window:
        queue.popleft()
    return queue


def detect(rows):
    pair = defaultdict(deque)     # (ip, user) -> failures
    by_ip = defaultdict(deque)    # ip -> failures
    by_user = defaultdict(deque)  # user -> failures
    active, alerts = set(), []

    def check(rule, key, hit, level, technique, row, detail):
        """Alert when a condition starts, not again while it stays true."""
        if not hit:
            active.discard((rule, key))
        elif (rule, key) not in active:
            active.add((rule, key))
            alerts.append({"rule": rule, "level": level, "technique": technique,
                           "timestamp": row["timestamp"], "username": row["username"],
                           "src_ip": row["src_ip"], "detail": detail})

    for row in sorted(rows, key=lambda r: r["timestamp"]):
        t = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
        user, ip = row["username"], row["src_ip"]
        fails = recent(pair[ip, user], t, SHORT)

        if row["result"] == "success":
            if len(fails) >= LIMIT:
                check("success_after_failures", (ip, user, t), True, "critical", "T1110.001",
                      row, f"login succeeded after {len(fails)} failures in 10 minutes")
            fails.clear()
            continue

        fails.append((t, user))
        check("brute_force", (ip, user), len(fails) >= LIMIT, "high", "T1110.001",
              row, f"{len(fails)} failures on one account from one IP in 10 minutes")

        by_ip[ip].append((t, user))
        users = {u for _, u in recent(by_ip[ip], t, LONG)}
        check("password_spray", ip, len(users) >= LIMIT, "high", "T1110.003",
              row, f"one IP failed on {len(users)} accounts within 1 hour")

        by_user[user].append((t, ip))
        ips = {i for _, i in recent(by_user[user], t, LONG)}
        check("distributed", user, len(ips) >= LIMIT, "medium", "T1110",
              row, f"one account had failures from {len(ips)} IPs within 1 hour")
    return alerts


if __name__ == "__main__":
    with open(LOGS, newline="") as f:
        found = detect(list(csv.DictReader(f)))
    print("Alerts on SIMULATED logs:", len(found))
    for a in found:
        print(f"  {a['timestamp']} {a['level']:8} {a['rule']:22} {a['username']} {a['src_ip']}")