#!/usr/bin/env python3
"""
log_analyzer.py - Linux Authentication Log Analyzer

Parses Linux-style auth logs (/var/log/auth.log format) to detect failed
login attempts, and flags source IPs that look like they're brute-forcing
SSH/login credentials.

Usage:
    python3 log_analyzer.py sample_data/auth.log
    python3 log_analyzer.py sample_data/auth.log --threshold 5 --window 60
    python3 log_analyzer.py sample_data/auth.log --json report.json
"""

import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime


# Matches lines like:
# Jul  4 22:14:03 webserver sshd[1234]: Failed password for root from 203.0.113.5 port 51514 ssh2
# Jul  4 22:14:05 webserver sshd[1234]: Failed password for invalid user admin from 198.51.100.9 port 41022 ssh2
FAILED_LOGIN_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+Failed password for (invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)

# Matches successful logins so we can flag "brute-force then success" as extra suspicious
ACCEPTED_LOGIN_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+Accepted password for (?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)

CURRENT_YEAR = datetime.now().year


def parse_timestamp(month: str, day: str, time_str: str) -> datetime:
    return datetime.strptime(f"{CURRENT_YEAR} {month} {int(day):02d} {time_str}", "%Y %b %d %H:%M:%S")


def parse_log(path: str):
    """Returns (failed_events, accepted_events) as lists of dicts."""
    failed_events = []
    accepted_events = []

    with open(path, "r") as f:
        for line in f:
            m = FAILED_LOGIN_RE.match(line)
            if m:
                failed_events.append({
                    "timestamp": parse_timestamp(m["month"], m["day"], m["time"]),
                    "user": m["user"],
                    "ip": m["ip"],
                    "raw": line.strip(),
                })
                continue
            m = ACCEPTED_LOGIN_RE.match(line)
            if m:
                accepted_events.append({
                    "timestamp": parse_timestamp(m["month"], m["day"], m["time"]),
                    "user": m["user"],
                    "ip": m["ip"],
                    "raw": line.strip(),
                })

    return failed_events, accepted_events


def detect_brute_force(failed_events, threshold=5, window_seconds=60):
    """
    Groups failed attempts by source IP and flags any IP with >= threshold
    failed attempts within any window_seconds-wide sliding window.
    """
    by_ip = defaultdict(list)
    for e in failed_events:
        by_ip[e["ip"]].append(e["timestamp"])

    alerts = []
    for ip, timestamps in by_ip.items():
        timestamps.sort()
        for i in range(len(timestamps)):
            window_end = timestamps[i]
            window_start_limit = window_end.timestamp() - window_seconds
            count_in_window = sum(
                1 for t in timestamps if window_start_limit <= t.timestamp() <= window_end.timestamp()
            )
            if count_in_window >= threshold:
                alerts.append({
                    "ip": ip,
                    "failed_attempts_in_window": count_in_window,
                    "window_seconds": window_seconds,
                    "last_attempt": window_end.isoformat(),
                })
                break  # one alert per offending IP is enough
    return alerts


def main():
    parser = argparse.ArgumentParser(description="Linux auth.log brute-force / failed-login analyzer")
    parser.add_argument("log_file", help="Path to an auth.log-style file")
    parser.add_argument("--threshold", type=int, default=5, help="Failed attempts within window to trigger an alert (default: 5)")
    parser.add_argument("--window", type=int, default=60, help="Sliding window size in seconds (default: 60)")
    parser.add_argument("--json", help="Write results to this JSON file", default=None)
    args = parser.parse_args()

    try:
        failed_events, accepted_events = parse_log(args.log_file)
    except FileNotFoundError:
        print(f"Error: file not found: {args.log_file}", file=sys.stderr)
        sys.exit(1)

    print(f"Parsed {len(failed_events)} failed login attempt(s) and {len(accepted_events)} accepted login(s) from {args.log_file}\n")

    alerts = detect_brute_force(failed_events, threshold=args.threshold, window_seconds=args.window)

    if not alerts:
        print("No brute-force patterns detected at the current threshold.")
    else:
        print(f"{len(alerts)} IP(s) flagged as likely brute-force sources:\n")
        for a in sorted(alerts, key=lambda x: -x["failed_attempts_in_window"]):
            print(f"  [ALERT] {a['ip']} — {a['failed_attempts_in_window']} failed attempts "
                  f"within {a['window_seconds']}s (last attempt: {a['last_attempt']})")

    # Cross-reference: did any flagged IP later succeed in logging in?
    flagged_ips = {a["ip"] for a in alerts}
    compromised = [e for e in accepted_events if e["ip"] in flagged_ips]
    if compromised:
        print("\n⚠ HIGH PRIORITY: the following account(s) were accessed successfully "
              "AFTER brute-force activity from the same IP:")
        for e in compromised:
            print(f"  {e['ip']} logged in as '{e['user']}' at {e['timestamp'].isoformat()}")

    # Top offending IPs by raw failed-attempt count (useful summary even below threshold)
    counts = defaultdict(int)
    for e in failed_events:
        counts[e["ip"]] += 1
    if counts:
        print("\nTop source IPs by total failed attempts:")
        for ip, count in sorted(counts.items(), key=lambda x: -x[1])[:5]:
            print(f"  {ip}: {count}")

    if args.json:
        payload = {
            "total_failed_attempts": len(failed_events),
            "total_accepted_logins": len(accepted_events),
            "brute_force_alerts": alerts,
            "compromised_after_brute_force": [
                {"ip": e["ip"], "user": e["user"], "timestamp": e["timestamp"].isoformat()}
                for e in compromised
            ],
            "top_offending_ips": dict(sorted(counts.items(), key=lambda x: -x[1])[:10]),
        }
        with open(args.json, "w") as f:
            json.dump(payload, f, indent=2)
        print(f"\nWrote report to {args.json}")


if __name__ == "__main__":
    main()
