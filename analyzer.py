import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path

DEFAULT_LOG_FILE = Path(__file__).resolve().parent / "sample_auth.log"
DEFAULT_THRESHOLD = 3

FAILED_SSH_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r".*Failed password for (?:invalid user )?(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<port>\d+)"
)

ACCEPTED_SSH_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r".*Accepted (?:password|publickey) for (?P<user>\S+)\s+"
    r"from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<port>\d+)"
)


def parse_ssh_logs(file_path):
    """Stream log lines and extract both failed and successful SSH logins."""
    failed_events = []
    accepted_events = []

    with open(file_path, "r") as file:
        for line in file:
            if "Failed password" in line:
                match = FAILED_SSH_PATTERN.search(line)
                if match:
                    failed_events.append(match.groupdict())
            elif "Accepted " in line:
                match = ACCEPTED_SSH_PATTERN.search(line)
                if match:
                    accepted_events.append(match.groupdict())

    return failed_events, accepted_events


def detect_threats(failed_events, accepted_events, threshold=DEFAULT_THRESHOLD):
    """Detect brute-force IPs and correlate them with successful logins."""
    ip_counts = Counter(event["ip"] for event in failed_events)
    targeted_users = {}
    accepted_by_ip = {}

    for event in failed_events:
        targeted_users.setdefault(event["ip"], set()).add(event["user"])

    for event in accepted_events:
        accepted_by_ip.setdefault(event["ip"], []).append(event)

    alerts = []
    for ip, count in ip_counts.most_common():
        if count >= threshold:
            suspicious_successes = accepted_by_ip.get(ip, [])
            if suspicious_successes:
                severity = "CRITICAL"
            elif count >= 5:
                severity = "HIGH"
            else:
                severity = "MEDIUM"

            alerts.append({
                "ip": ip,
                "failed_attempts": count,
                "targeted_users": sorted(targeted_users[ip]),
                "successful_logins_after_failures": len(suspicious_successes),
                "severity": severity,
            })

    return ip_counts, alerts


def export_json(alerts, output_path):
    """Save alerts to a formatted JSON report."""
    with open(output_path, "w") as file:
        json.dump(alerts, file, indent=4)
    print(f"\n[Saved] JSON report written to {output_path}")


def export_csv(alerts, output_path):
    """Save alerts to a CSV report."""
    fieldnames = [
        "ip",
        "failed_attempts",
        "successful_logins_after_failures",
        "severity",
        "targeted_users",
    ]
    with open(output_path, "w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        for alert in alerts:
            row = alert.copy()
            row["targeted_users"] = "; ".join(row["targeted_users"])
            writer.writerow(row)
    print(f"[Saved] CSV report written to {output_path}")


def parse_args():
    parser = argparse.ArgumentParser(
        description="Analyze Linux SSH auth logs for brute-force activity."
    )
    parser.add_argument(
        "logfile",
        nargs="?",
        type=Path,
        default=DEFAULT_LOG_FILE,
        help="Path to the SSH auth log file (default: sample_auth.log)",
    )
    parser.add_argument(
        "-t", "--threshold",
        type=int,
        default=DEFAULT_THRESHOLD,
        help="Minimum failed attempts to trigger an alert (default: 3)",
    )
    parser.add_argument(
        "--json",
        type=Path,
        help="Optional path to export alerts as a JSON file",
    )
    parser.add_argument(
        "--csv",
        type=Path,
        help="Optional path to export alerts as a CSV file",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()

    if not args.logfile.exists():
        raise SystemExit(f"Error: Log file not found: {args.logfile}")

    failed_events, accepted_events = parse_ssh_logs(args.logfile)
    ip_counts, alerts = detect_threats(
        failed_events, accepted_events, threshold=args.threshold
    )

    print(
        f"Parsed {len(failed_events)} failed and "
        f"{len(accepted_events)} accepted SSH login events.\n"
    )

    print("--- Attempts by IP ---")
    for ip, count in ip_counts.most_common():
        print(f"  {ip}: {count} failed attempt(s)")

    print("\n--- Threat Alerts ---")
    if not alerts:
        print("  No brute-force activity detected.")
    else:
        for alert in alerts:
            users = ", ".join(alert["targeted_users"])
            extra = ""
            if alert["successful_logins_after_failures"]:
                extra = (
                    f" | {alert['successful_logins_after_failures']} "
                    "successful login(s) detected"
                )
            print(
                f"  [{alert['severity']}] {alert['ip']} — "
                f"{alert['failed_attempts']} failures | Targeted users: {users}{extra}"
            )

    if args.json:
        export_json(alerts, args.json)
    if args.csv:
        export_csv(alerts, args.csv)