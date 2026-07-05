#!/usr/bin/env python3
"""
generate_sample_log.py

Creates a synthetic Linux auth.log file containing:
  - Normal, occasional failed logins (typos, forgotten passwords)
  - A brute-force burst from one IP against the 'root' account
  - A brute-force burst that eventually succeeds (simulates a compromised account)

This gives you real, realistic-looking sample data to demo log_analyzer.py
without needing access to an actual production server's logs.
"""

import os
import random
from datetime import datetime, timedelta

OUT_PATH = "sample_data/auth.log"
HOST = "webserver01"


def fmt(ts: datetime) -> str:
    return ts.strftime("%b %e %H:%M:%S").replace("  ", " ")


def main():
    os.makedirs("sample_data", exist_ok=True)
    lines = []
    now = datetime.now().replace(microsecond=0)
    pid = 10000

    # 1. A few normal, isolated failed logins (legitimate users mistyping passwords)
    normal_ips = ["10.0.0.15", "10.0.0.22", "10.0.0.31"]
    for i, ip in enumerate(normal_ips):
        ts = now - timedelta(minutes=90 - i * 10)
        pid += 1
        lines.append(f"{fmt(ts)} {HOST} sshd[{pid}]: Failed password for dave from {ip} port 4100{i} ssh2")
        # they succeed shortly after on the correct password
        ts2 = ts + timedelta(seconds=8)
        lines.append(f"{fmt(ts2)} {HOST} sshd[{pid}]: Accepted password for dave from {ip} port 4100{i} ssh2")

    # 2. Brute-force burst against 'root' from a single attacker IP (does NOT succeed)
    attacker_ip = "203.0.113.77"
    burst_start = now - timedelta(minutes=45)
    for i in range(12):
        ts = burst_start + timedelta(seconds=i * 3)
        pid += 1
        lines.append(f"{fmt(ts)} {HOST} sshd[{pid}]: Failed password for root from {attacker_ip} port {50000+i} ssh2")

    # 3. Brute-force burst against 'admin' that eventually succeeds (compromised account scenario)
    attacker_ip_2 = "198.51.100.42"
    burst2_start = now - timedelta(minutes=20)
    for i in range(9):
        ts = burst2_start + timedelta(seconds=i * 4)
        pid += 1
        lines.append(f"{fmt(ts)} {HOST} sshd[{pid}]: Failed password for invalid user admin from {attacker_ip_2} port {60000+i} ssh2")
    # then a successful login from the same IP right after
    ts_success = burst2_start + timedelta(seconds=9 * 4 + 5)
    pid += 1
    lines.append(f"{fmt(ts_success)} {HOST} sshd[{pid}]: Accepted password for admin from {attacker_ip_2} port 60099 ssh2")

    random.shuffle(lines[3:6])  # light shuffle to feel more like an interleaved real log (keep bursts mostly intact)
    with open(OUT_PATH, "w") as f:
        f.write("\n".join(lines) + "\n")

    print(f"Wrote {len(lines)} log lines to {OUT_PATH}")


if __name__ == "__main__":
    main()
