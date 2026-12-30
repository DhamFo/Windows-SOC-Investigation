import sys
import csv
from datetime import datetime, timedelta
from collections import Counter, defaultdict

INPUT_FILE = "data/real_security_event.csv"

FAILED_LOGIN_THERSHOLD = 3
DETECTION_WINDOW = timedelta(minutes=5)
CORRELATION_WINDOW = timedelta(minutes=10)

def get_value(row, *keys):
    """Support different CSV column names."""
    
    for key in keys:
        value = row.get(key)
        
        if value is not None and value.strip():
            
            return value.strip()
        
    return ""
def parse_time(value):
    """Convert CSV timestamp into datetime."""

    if not value:
        return None

    formats = ["%Y-%m-%d %H:%M:%S", "%d-%m-%Y %I:%M:%S %p", "%d/%m/%Y %I:%M:%S %p", "%d/%m/%Y %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"]

    for fmt in formats:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None

    
def load_events(filename):

    events = []

    with open(filename, "r", newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        for row in reader:
            event_id = get_value(row, "EventID", "EventId")
            
            try:
                event_id = int(event_id)
                
            except ValueError:
                continue

            timestamp = parse_time(get_value(row, "TimeCreated", "TimeStamp"))

            if timestamp is None:
                continue

            events.append({
                "time":timestamp,
                "id":event_id,
                "account":get_value(row, "AccountName", "Account", "TargetUserName"),
                "ip":get_value(row, "SourceIP"),
                "process":get_value(row, "ProcessName"),
                "message":get_value(row, "Message"),
                "logon_type":get_value(row, "LogonType"),
                "workstation": get_value(row, "WorkStation", "WorkstationName"), 
                "command_line": get_value(row, "CommandLine")
            })

    return sorted(events, key=lambda event: event["time"])

def analyse_events(events):

    event_counts = Counter(event["id"] for event in events)

    failed_logins = defaultdict(list)
    successful_events = defaultdict(list)

    alerts = []

    # Collect login activity
    
    for event in events:

        account = event["account"]
        ip = event["ip"]

        key = (account, ip)

        if event["id"] == 4625:
            failed_logins[key].append(event)

        elif event["id"] == 4624:
            successful_events[key].append(event)

    # Detect repeated failed logins
    for (account, ip), failures in failed_logins.items():

        for current in failures:

            window_event = [
                event for event in failures
                if timedelta(0) <= current["time"] - event["time"] <= DETECTION_WINDOW
            ]

            if len(window_event) >= FAILED_LOGIN_THERSHOLD:
                alerts.append(
                    f"[HIGH] Possible brute-force activity:"
                    f"{len(window_event)} failed logins "
                    f"for account {account} from {ip}"
                )

                break

    #Detect distributed brute-force attacks

    account_activity = defaultdict(list)

    for (account, ip), failures in failed_logins.items():
        account_activity[account].extend(failures)

    for account, failures in account_activity.items():

        failures.sort(key=lambda event: event["time"])

        for current in failures:

            recent = [
                event for event in failures
                if timedelta(0) <= current["time"] - event["time"] <= DETECTION_WINDOW
            ]

            attacking_ips = {
                event["ip"] for event in recent
            }

            if len(attacking_ips) >= 3:
                alerts.append(
                    f"[HIGH] Distributed brute-force attack: "
                    f"{len(attacking_ips)} IP addresses "
                    f"targeting account {account}"
                )
                break

    # Detect password spraying

    ip_activity = defaultdict(list)

    for (account, ip), failures in failed_logins.items():

        failures.sort(key=lambda event: event["time"])

        for current in failures:

            recent = [
                event for event in failures
                if timedelta(0) <= current["time"] - event["time"] <= DETECTION_WINDOW
            ]

            targeted_accounts = {
                event["account"].lower() for event in recent
            }

            if len(targeted_accounts) >= 5:
                alerts.append(
                    f"[HIGH] Possible password spraying: "
                    f"IP {ip} attempted logins against "
                    f"{len(targeted_accounts)} accounts"
                )
                break

    # Detect successful login after repeated failures

    for account, successes in failed_logins.items():

        account_failures = [
            event 
            for (failed_account, ip), failures in failed_logins.items()
            if failed_account == account
            for event in failures
        ]

        for success in successes:

            previous_failures = [
                event for event in failures
                if timedelta(0) <= success["time"] - event["time"] <= CORRELATION_WINDOW
            ]

            if len(previous_failures) >= FAILED_LOGIN_THERSHOLD:
                alerts.append(
                    f"[CRITICAL] Successful login after repeated "
                    f"failures: account {account} logged in after"
                    f"{len(previous_failures)} failed attempts"
                )
                break

    # Investigate account and privilege changes

    for event in events:

        if event["id"] == 4720:
            alerts.append(
                f"[HIGH] New user account created: "
                f"{event['account']}"
            )

        elif event["id"] == 4732:
            alerts.append(
                f"[HIGH] User added to a security group: "
                f"{event['account']}"
            )

        elif event["id"] == 4672:
            alerts.append(
                f"[MEDIUM] Special privileges assigned: "
                f"{event['account']}"
            )

        elif event["id"] == 4740:
            alerts.append(
                f"[HIGH] Account locked out: "
                f"{event['account']}"
            )

        elif event["id"] == 4688:
            process = event["process"].lower()

            if "powershell" in process and (
                "-enc" in process or "-encodedcommand" in process
            ):
                alerts.append(
                    "[HIGH] PowerShell process with encoded command detected"
                )
    return event_counts, list(dict.fromkeys(alerts))

def main():

    filename = sys.argv[1] if len(sys.argv) > 1 else INPUT_FILE

    print("\n===== WINDOWS SOC LOG ANALYSER =====\n")

    try:
        events = load_events(filename)

    except FileNotFoundError:
        print(f"[ERROR] File not found: {filename}")
        return

    except OSError as error:
        print(f"[ERROR] Could not read file: {error}")
        return

    if not events:
        print("No valid events found.")
        return

    event_counts, alerts = analyse_events(events)

    print(f"Total events analysed: {len(events)}")

    print("\n----- EVENT SUMMARY -----")

    for event_id, count in sorted(event_counts.items()):
        print(f"Event ID {event_id}: {count}")

    print("\n----- SECURITY ALERTS -----")

    if alerts:
        for number, alert in enumerate(alerts, start=1):
            print(f"{number}. {alert}")

    else:
        print("No suspicious patterns detected.")

    print("\n===== INVESTIGATION COMPLETE =====")


if __name__ == "__main__":
    main()