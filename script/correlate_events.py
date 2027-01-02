
import csv
import os
import sys
from datetime import datetime, timedelta
from collections import Counter

CORRELATION_WINDOW = timedelta(minutes=10)

OUTPUT_FILE = "reports/sample_auth_sysmon_correlation.csv"


def get_value(row, *keys):
    for key in keys:
        value = row.get(key, "")

        if value and value.strip():
            return value.strip()

    return ""


def normalize_user(username):
    """Normalize DOMAIN\\username and username@domain formats."""

    username = username.strip().lower()

    if "\\" in username:
        username = username.rsplit("\\", 1)[-1]

    if "@" in username:
        username = username.split("@", 1)[0]

    return username


def parse_time(value):
    if not value:
        return None

    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%d-%m-%Y %I:%M:%S %p",
        "%d/%m/%Y %I:%M:%S %p",
        "%d/%m/%Y %H:%M:%S"
    ]

    for fmt in formats:
        try:
            return datetime.strptime(value.strip(), fmt)
        except ValueError:
            continue

    try:
        return datetime.fromisoformat(value.strip())
    except ValueError:
        return None


def load_windows_events(filename):

    events = []

    with open(filename, "r", newline="", encoding="utf-8-sig") as file:

        reader = csv.DictReader(file)

        for row in reader:

            try:
                event_id = int(get_value(row, "EventId", "EventID"))
            except ValueError:
                continue

            timestamp = parse_time(
                get_value(row, "TimeStamp", "Timestamp", "TimeCreated")
            )

            if timestamp is None:
                continue

            events.append({
                "time": timestamp,
                "event_id": event_id,
                "account": normalize_user(
                    get_value(row, "Account", "AccountName")
                ),
                "ip": get_value(row, "SourceIP"),
                "logon_type": get_value(row, "LogonType"),
                "workstation": get_value(
                    row, "WorkStation", "Workstation"
                )
            })

    return sorted(events, key=lambda event: event["time"])


def load_sysmon_alerts(filename):

    alerts = []

    with open(filename, "r", newline="", encoding="utf-8-sig") as file:

        reader = csv.DictReader(file)

        for row in reader:

            timestamp = parse_time(
                get_value(row, "Timestamp", "TimeCreated")
            )

            if timestamp is None:
                continue

            alerts.append({
                "time": timestamp,
                "user": normalize_user(
                    get_value(row, "User")
                ),
                "process": get_value(row, "Process"),
                "command_line": get_value(row, "Command Line"),
                "parent_process": get_value(row, "Parent Process"),
                "detection": get_value(row, "Detection"),
                "severity": get_value(row, "Severity"),
                "description": get_value(row, "Description")
            })

    return sorted(alerts, key=lambda alert: alert["time"])


def correlate_events(windows_events, sysmon_alerts):

    successful_logins = [
        event for event in windows_events
        if event["event_id"] == 4624
        and event["account"]
    ]

    failed_logins = [
        event for event in windows_events
        if event["event_id"] == 4625
        and event["account"]
    ]

    correlation_rows = []

    for login in successful_logins:

        account = login["account"]

        login_time = login["time"]

        # Find failed login attempts before successful login.

        previous_failures = [
            event for event in failed_logins
            if event["account"] == account
            and timedelta(0) <= login_time - event["time"]
            <= CORRELATION_WINDOW
        ]

        # Find suspicious Sysmon activity after successful login.

        related_alerts = [
            alert for alert in sysmon_alerts
            if alert["user"]
            and alert["user"] == account
            and timedelta(0) <= alert["time"] - login_time
            <= CORRELATION_WINDOW
        ]

        for alert in related_alerts:

            correlation_rows.append({
                "Login Timestamp": login_time.strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),
                "Account": account,
                "Source IP": login["ip"],
                "Logon Type": login["logon_type"],
                "Workstation": login["workstation"],
                "Previous Failed Logins": len(previous_failures),
                "Process Timestamp": alert["time"].strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),
                "Process": alert["process"],
                "Command Line": alert["command_line"],
                "Parent Process": alert["parent_process"],
                "Detection": alert["detection"],
                "Process Severity": alert["severity"],
                "Description": alert["description"],
                "Time Difference (Seconds)": int(
                    (alert["time"] - login_time).total_seconds()
                ),
                "Correlation": (
                    "Suspicious Process After Successful Login"
                ),
                "Correlation Severity": (
                    "HIGH" if previous_failures else "MEDIUM"
                )
            })

    return correlation_rows


def main():

    print("\n===== AUTHENTICATION + SYSMON CORRELATION =====\n")

    if len(sys.argv) != 3:
        print(
            "Usage: python correlate_events.py "
            "<windows_security_csv> <sysmon_alerts_csv>"
        )
        return

    windows_file = sys.argv[1]
    sysmon_file = sys.argv[2]

    for filename in (windows_file, sysmon_file):

        if not os.path.exists(filename):
            print(f"[ERROR] File not found: {filename}")
            return

    try:
        windows_events = load_windows_events(windows_file)
        sysmon_alerts = load_sysmon_alerts(sysmon_file)

    except (OSError, csv.Error) as error:
        print(f"[ERROR] Could not read input files: {error}")
        return

    print(f"Windows events loaded: {len(windows_events)}")
    print(f"Sysmon alerts loaded: {len(sysmon_alerts)}")

    correlation_rows = correlate_events(
        windows_events,
        sysmon_alerts
    )

    os.makedirs("reports", exist_ok=True)

    fieldnames = [
        "Login Timestamp",
        "Account",
        "Source IP",
        "Logon Type",
        "Workstation",
        "Previous Failed Logins",
        "Process Timestamp",
        "Process",
        "Command Line",
        "Parent Process",
        "Detection",
        "Process Severity",
        "Description",
        "Time Difference (Seconds)",
        "Correlation",
        "Correlation Severity"
    ]

    with open(
        OUTPUT_FILE,
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(correlation_rows)

    print("\n----- CORRELATION SUMMARY -----")

    if correlation_rows:

        severity_counts = Counter(
            row["Correlation Severity"]
            for row in correlation_rows
        )

        for severity, count in severity_counts.items():
            print(f"{severity}: {count}")

        print("\nCorrelated events:")

        for number, row in enumerate(correlation_rows, start=1):

            print(
                f"{number}. Account: {row['Account']} | "
                f"Process: {row['Process']} | "
                f"Detection: {row['Detection']} | "
                f"Severity: {row['Correlation Severity']}"
            )

    else:
        print("No matching authentication and Sysmon activity found.")

    print(f"\nTotal correlations: {len(correlation_rows)}")
    print(f"Report saved to: {OUTPUT_FILE}")

    print("\n===== CORRELATION COMPLETE =====")


if __name__ == "__main__":
    main()
