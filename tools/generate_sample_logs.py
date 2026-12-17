"""Generate a realistic, reproducible SSH auth log with planted attacks.

    python tools/generate_sample_logs.py samples/auth.log

Attacker IPs come from the RFC 5737 documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24), so they can never belong to a real host.

Planted scenarios (the "answer key" for the detector):
  1. 203.0.113.45   dictionary attack on root, ~40 attempts in ~2 min   -> HIGH
  2. 198.51.100.23  password spraying across many usernames, then a
                    SUCCESSFUL login as 'deploy'                        -> CRITICAL
  3. 192.0.2.77     low-and-slow: 1 attempt every ~10 minutes           -> missed (known limitation)
  Background: normal logins by alice/bob/deploy, including occasional
  password typos (1 failure then success), plus cron/sudo noise.
"""

from __future__ import annotations

import argparse
import random
from datetime import datetime, timedelta
from pathlib import Path

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
HOST = "web01"


def _line(ts: datetime, process: str, pid: int, message: str) -> str:
    return f"{MONTHS[ts.month - 1]} {ts.day:>2} {ts:%H:%M:%S} {HOST} {process}[{pid}]: {message}"


def generate(seed: int = 1337, start: datetime = datetime(2026, 12, 15)) -> list[str]:
    rng = random.Random(seed)
    entries: list[tuple[datetime, str]] = []

    def add(ts: datetime, process: str, pid: int, message: str) -> None:
        entries.append((ts, _line(ts, process, pid, message)))

    def pid() -> int:
        return rng.randint(1000, 60000)

    def port() -> int:
        return rng.randint(40000, 65000)

    # --- Background: legitimate users -------------------------------------
    users = {"alice": "10.0.0.12", "bob": "10.0.0.15", "deploy": "10.0.0.40"}
    for _ in range(60):
        user = rng.choice(list(users))
        ip, p, ts = users[user], pid(), start + timedelta(seconds=rng.randint(0, 86_399))
        if rng.random() < 0.15:  # typo, then success
            add(ts, "sshd", p, f"Failed password for {user} from {ip} port {port()} ssh2")
            ts += timedelta(seconds=rng.randint(3, 15))
            add(ts, "sshd", p, f"Accepted password for {user} from {ip} port {port()} ssh2")
        else:
            add(ts, "sshd", p,
                f"Accepted publickey for {user} from {ip} port {port()} ssh2: ED25519 SHA256:"
                f"{rng.getrandbits(128):032x}")
        add(ts + timedelta(seconds=1), "sshd", p,
            f"pam_unix(sshd:session): session opened for user {user}(uid=1001) by (uid=0)")

    for hour in range(24):
        ts = start + timedelta(hours=hour, minutes=17)
        add(ts, "CRON", pid(), "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)")
        add(ts + timedelta(seconds=1), "CRON", pid(), "pam_unix(cron:session): session closed for user root")
    for _ in range(8):
        ts = start + timedelta(seconds=rng.randint(0, 86_399))
        add(ts, "sudo", pid(), "   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update")

    # --- Scenario 1: dictionary attack on root ----------------------------
    ts = start + timedelta(hours=3, minutes=12)
    for _ in range(40):
        ts += timedelta(seconds=rng.uniform(1.5, 4.0))
        add(ts, "sshd", pid(), f"Failed password for root from 203.0.113.45 port {port()} ssh2")
    add(ts + timedelta(seconds=2), "sshd", pid(),
        f"Connection closed by authenticating user root 203.0.113.45 port {port()} [preauth]")

    # --- Scenario 2: password spraying, then compromise --------------------
    ip = "198.51.100.23"
    spray = ["admin", "test", "oracle", "ubuntu", "postgres", "git", "user", "guest", "pi", "ftpuser"]
    ts = start + timedelta(hours=14, minutes=40)
    for _ in range(30):
        ts += timedelta(seconds=rng.uniform(2.0, 5.0))
        user, p = rng.choice(spray), pid()
        add(ts, "sshd", p, f"Invalid user {user} from {ip} port {port()}")
        add(ts, "sshd", p, f"Failed password for invalid user {user} from {ip} port {port()} ssh2")
    for _ in range(2):
        ts += timedelta(seconds=rng.uniform(2.0, 5.0))
        add(ts, "sshd", pid(), f"Failed password for deploy from {ip} port {port()} ssh2")
    ts += timedelta(seconds=4)
    p = pid()
    add(ts, "sshd", p, f"Accepted password for deploy from {ip} port {port()} ssh2")
    add(ts + timedelta(seconds=1), "sshd", p,
        "pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)")

    # --- Scenario 3: low-and-slow (should NOT trigger the 60s rule) ---------
    ts = start + timedelta(hours=20)
    for _ in range(12):
        ts += timedelta(minutes=rng.uniform(9, 11))
        add(ts, "sshd", pid(), f"Failed password for admin from 192.0.2.77 port {port()} ssh2")

    entries.sort(key=lambda e: e[0])
    return [line for _, line in entries]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("output", type=Path)
    parser.add_argument("--seed", type=int, default=1337)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    lines = generate(seed=args.seed)
    args.output.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {len(lines)} lines to {args.output}")


if __name__ == "__main__":
    main()
