import sys
import csv
from datetime import datetime, timedelta
from collections import Counter, defaultdict

INPUT_FILE = "data/sample_security_events.csv"

FAILED_LOGIN_THERSHOLD = 3
DETECTION_WINDOW = timedelta(minutes=5)
CORRELATION_WINDOW = timedelta(minutes=10)

def get_value(row, *keys):
    """Support different CSV column names."""
    #print(keys)
    for key in keys:
        value = row.get(key)
        #print(value)
        if value is not None and value.strip():
            #print(value.strip())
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

        #print("Id \n")
        for row in reader:
            event_id = get_value(row, "EventID", "EventId")
            #print(event_id)
            try:
                event_id = int(event_id)
                #print(event_id)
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
                "workstation": get_value(row, "WorkStation", "WorkstationName")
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
    for key, failures in failed_logins.items():
        account, ip = key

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

    # Detect successful login after repeated failures

    for key, failures in failed_logins.items():
        account, ip = key

        for success in successful_events.get(key, []):

            previous_failures = [
                event for event in failures
                if timedelta(0) <= success["time"] - event["time"] <= CORRELATION_WINDOW
            ]

            if len(previous_failures) >= FAILED_LOGIN_THERSHOLD:
                alerts.append(
                    f"[CRITICAL] Successful login after repeated "
                    f"failures: account {account}, source {ip}"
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
    return event_counts, alerts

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