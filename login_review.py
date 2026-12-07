"""Review a fictional sign-in CSV for repeated failures. All times are UTC."""

import argparse
import csv
import ipaddress
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path


TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
REQUIRED_COLUMNS = {"timestamp", "username", "status", "source_ip"}


def load_records(csv_path):
    """Return valid records and skipped-row reasons; reject bad headers."""
    records = []
    issues = []
    with Path(csv_path).open(newline="", encoding="utf-8-sig") as csv_file:
        reader = csv.DictReader(csv_file, strict=True)
        headers = reader.fieldnames
        if not headers or not REQUIRED_COLUMNS.issubset(headers):
            raise ValueError("CSV must include timestamp, username, status, "
                             "and source_ip column headings.")
        if len(headers) != len(set(headers)):
            raise ValueError("CSV has duplicate column headings.")

        for row in reader:
            try:
                if None in row:
                    raise ValueError("more values than column headings")
                values = {name: (row[name] or "").strip()
                          for name in REQUIRED_COLUMNS}
                if not all(values.values()):
                    raise ValueError("a required value is missing")
                timestamp = datetime.strptime(values["timestamp"], TIME_FORMAT)
                if timestamp.strftime(TIME_FORMAT) != values["timestamp"]:
                    raise ValueError("timestamp must be YYYY-MM-DD HH:MM:SS")
                status = values["status"].lower()
                if status not in {"success", "failure"}:
                    raise ValueError("status must be success or failure")
                source_ip = str(ipaddress.ip_address(values["source_ip"]))
                records.append({
                    "timestamp": timestamp.replace(tzinfo=timezone.utc),
                    "username": values["username"],
                    "status": status,
                    "source_ip": source_ip,
                })
            except ValueError as error:
                issues.append(f"Line {reader.line_num}: {error}")
    return records, issues


def find_alerts(records, threshold=5, window_minutes=10):
    """Find each pair's largest qualifying window; keep the earliest tie."""
    for name, value in (("threshold", threshold),
                        ("window_minutes", window_minutes)):
        if type(value) is not int or value < 1:
            raise ValueError(f"{name} must be a positive integer")
    window_length = timedelta(minutes=window_minutes)
    recent_failures = defaultdict(deque)
    best_windows = {}

    # Sorting makes results independent of the order of the CSV's rows.
    for record in sorted(records, key=lambda item: item["timestamp"]):
        if record["status"] != "failure":
            continue
        pair = (record["username"], record["source_ip"])
        timestamp = record["timestamp"]
        recent = recent_failures[pair]
        # Exactly ten minutes is included. Successes do not erase failures.
        while recent and timestamp - recent[0] > window_length:
            recent.popleft()
        recent.append(timestamp)

        previous_count = best_windows.get(pair, {}).get("failure_count", 0)
        if len(recent) >= threshold and len(recent) > previous_count:
            # Store a snapshot, since the deque changes with later records.
            best_windows[pair] = {
                "username": pair[0],
                "source_ip": pair[1],
                "failure_count": len(recent),
                "first_failure": recent[0],
                "last_failure": recent[-1],
            }
    return [best_windows[pair] for pair in sorted(best_windows)]


def build_report(records, issues, alerts, threshold=5, window_minutes=10):
    """Build a readable report of counts, qualifying patterns, and bad rows."""
    failures = sum(record["status"] == "failure" for record in records)
    lines = [
        "Python Login Record Review",
        "All timestamps are UTC.",
        f"Rule: at least {threshold} failures for the same username and IP",
        f"within {window_minutes} minutes, including the exact boundary.",
        "",
        f"Valid records: {len(records)}",
        f"Successful sign-ins: {len(records) - failures}",
        f"Failed sign-ins: {failures}",
        f"Skipped records: {len(issues)}",
        f"Alerted username/IP pairs: {len(alerts)}",
        "",
        "Only the largest qualifying window per pair is shown.",
        "For equal counts, the earliest window is kept.",
    ]
    if not alerts:
        lines.append("No username/IP pair met the rule.")
    for alert in alerts:
        lines.extend([
            "",
            f"Username: {alert['username']}",
            f"Source IP: {alert['source_ip']}",
            f"Failures in window: {alert['failure_count']}",
            "First failure: " + alert["first_failure"].strftime(TIME_FORMAT),
            "Last failure: " + alert["last_failure"].strftime(TIME_FORMAT),
        ])
    lines.extend([
        "",
        "Alerts need human review; this pattern does not prove an attack.",
        "",
        "Skipped record details:",
    ])
    lines.extend(issues or ["None."])
    return "\n".join(lines) + "\n"


def main(argv=None):
    """Load the CSV, check the rule, and save and display the report."""
    project_folder = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path,
                        default=project_folder / "login_records.csv",
                        help="CSV to review (default: beside this script)")
    parser.add_argument("--output", type=Path,
                        default=project_folder / "login_review_report.txt",
                        help="report destination (default: beside script)")
    args = parser.parse_args(argv)
    try:
        same_path = args.input.resolve() == args.output.resolve()
        same_file = (args.input.exists() and args.output.exists()
                     and args.input.samefile(args.output))
        if same_path or same_file:
            raise ValueError("Output report must not replace the input CSV.")
        records, issues = load_records(args.input)
        alerts = find_alerts(records)
        report = build_report(records, issues, alerts)
        args.output.write_text(report, encoding="utf-8")
    except (OSError, UnicodeError, csv.Error, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    print(report, end="")
    print(f"Report saved to: {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())