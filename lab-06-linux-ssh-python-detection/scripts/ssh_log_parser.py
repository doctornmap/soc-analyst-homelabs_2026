#!/usr/bin/env python3
"""
SSH Auth Log Parser & Brute-Force Detector (Lab 06)
Parses Linux SSH authentication logs (auth.log or journalctl export),
counts failed/accepted logins, flags brute-force IPs, correlates
failed attempts with accepted logins from the same IP, and saves CSV.
"""

import argparse
import csv
import re
from collections import Counter, defaultdict

TIMESTAMP_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)"
    r"|(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))"
)

FAILED_RE = re.compile(
    r"Failed password for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+) port (?P<port>\d+)"
)

ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) "
    r"from (?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+) port (?P<port>\d+)"
)


def parse_log(log_path: str, threshold: int, csv_path: str) -> None:
    total_lines = 0
    failed_count = 0
    invalid_user_count = 0
    accepted_count = 0

    failed_by_ip = Counter()
    failed_by_user = Counter()
    accepted_by_ip = defaultdict(list)
    events_for_csv = []

    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            total_lines += 1
            if "sshd" not in line:
                continue

            ts_match = TIMESTAMP_RE.search(line)
            ts = ts_match.group("ts") if ts_match else "unknown"

            failed_match = FAILED_RE.search(line)
            if failed_match:
                user = failed_match.group("user")
                ip = failed_match.group("ip")
                port = failed_match.group("port")
                is_invalid = bool(failed_match.group("invalid"))

                failed_count += 1
                if is_invalid:
                    invalid_user_count += 1
                failed_by_ip[ip] += 1
                failed_by_user[user] += 1

                events_for_csv.append({
                    "timestamp": ts,
                    "event_type": "INVALID_USER_FAIL" if is_invalid else "FAILED_PASSWORD",
                    "source_ip": ip,
                    "username": user,
                    "port": port,
                })
                continue

            accepted_match = ACCEPTED_RE.search(line)
            if accepted_match:
                user = accepted_match.group("user")
                ip = accepted_match.group("ip")
                port = accepted_match.group("port")
                method = accepted_match.group("method")

                accepted_count += 1
                accepted_by_ip[ip].append((ts, user, method))

                events_for_csv.append({
                    "timestamp": ts,
                    "event_type": f"ACCEPTED_{method.upper()}",
                    "source_ip": ip,
                    "username": user,
                    "port": port,
                })

    print("=" * 60)
    print("SSH AUTH LOG TRIAGE REPORT")
    print("=" * 60)
    print(f"Log file scanned     : {log_path}")
    print(f"Total lines read     : {total_lines}")
    print(f"Failed password hits : {failed_count} (invalid users: {invalid_user_count})")
    print(f"Accepted logins      : {accepted_count}")
    print(f"Alert threshold      : >= {threshold} failed attempts per IP")
    print("-" * 60)

    print("\nTop Source IPs (Failed Attempts):")
    if failed_by_ip:
        for ip, count in failed_by_ip.most_common(10):
            flag = " [ALERT: BRUTE FORCE]" if count >= threshold else ""
            print(f"  {ip:<18} {count:>4} attempts{flag}")
    else:
        print("  None found.")

    print("\nTop Targeted Usernames:")
    if failed_by_user:
        for user, count in failed_by_user.most_common(10):
            print(f"  {user:<18} {count:>4} attempts")
    else:
        print("  None found.")

    print("\nPossible Compromise Correlation (Failed -> Accepted Same IP):")
    compromise_found = False
    for ip, logins in accepted_by_ip.items():
        if failed_by_ip[ip] >= threshold:
            compromise_found = True
            for ts, user, method in logins:
                print(
                    f"  [CRITICAL] {ip} had {failed_by_ip[ip]} failures, "
                    f"then ACCEPTED ({method}) as '{user}' at {ts}"
                )
    if not compromise_found:
        print("  None detected above threshold.")

    with open(csv_path, "w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=["timestamp", "event_type", "source_ip", "username", "port"],
        )
        writer.writeheader()
        writer.writerows(events_for_csv)

    print("\n" + "-" * 60)
    print(f"CSV report exported  : {csv_path} ({len(events_for_csv)} SSH events)")
    print("=" * 60)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Parse Linux SSH auth logs and detect brute-force attacks."
    )
    parser.add_argument("logfile", help="Path to auth.log or journalctl SSH export")
    parser.add_argument(
        "-t", "--threshold", type=int, default=5,
        help="Failed attempts per IP to trigger brute-force alert (default: 5)"
    )
    parser.add_argument(
        "-o", "--output", default="ssh_alerts_summary.csv",
        help="Output CSV file path (default: ssh_alerts_summary.csv)"
    )
    args = parser.parse_args()
    parse_log(args.logfile, args.threshold, args.output)


if __name__ == "__main__":
    main()
