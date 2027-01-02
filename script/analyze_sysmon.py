import csv
import os
from collections import Counter

INPUT_FILE = "data/sample_sysmon_events.csv"
OUTPUT_FILE = "reports/sample_sysmon_detection_alerts.csv"

OFFICE_PROCESSES = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe"
}

SCRIPT_INTERPRETERS = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe"
}

SUSPICIOUS_LOCATIONS = (
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
    "\\downloads\\"
)

def get_value(row, *keys):

    for key in keys:
        value = row.get(key, "")

        if value and value.strip():
            return value.strip()
    return ""

def get_filename(path):
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def detect_process_activity(event):

    alerts = []

    image = event["image"].lower()
    command = event["command_line"].lower()
    parent_image = event["parent_image"].lower()

    process_name = get_filename(image)
    parent_name = get_filename(parent_image)

    # Rule 1: Encoded PowerShell
    if process_name in {"powershell.exe", "pwsh.exe"}:
        if "-enc" in command or "-encodedcommand" in command:
            alerts.append({
                "Detection": "Encoded PowerShell",
                "Severity": "HIGH",
                "Description": "PowerShell process contains an encoded command."
            })

    # Rule 2: Office application launching a script interpreter
    if parent_name in OFFICE_PROCESSES:
        if process_name in SCRIPT_INTERPRETERS:
            alerts.append({
                "Detection": "Suspicious Office Child Process",
                "Severity": "HIGH",
                "Description": (
                    f"{parent_name} launched {process_name}."
                )
            })

    # Rule 3: Process launched from a user-writable location
    if any(location in image for location in SUSPICIOUS_LOCATIONS):
        alerts.append({
            "Detection": "Execution From Suspicious Location",
            "Severity": "MEDIUM",
            "Description": (
                "Process image is located in a user-writable directory."
            )
        })

    return alerts


def main():

    print("\n===== SYSMON PROCESS ANALYSER =====\n")

    if not os.path.exists(INPUT_FILE):
        print(f"[ERROR] Input file not found: {INPUT_FILE}")
        return

    events = []
    event_counts = Counter()

    with open(INPUT_FILE, "r", newline="", encoding="utf-8-sig") as file:

        reader = csv.DictReader(file)

        for row in reader:
            try:
                event_id = int(get_value(row, "EventId", "EventID"))
            except ValueError:
                continue

            event_counts[event_id] += 1

            if event_id != 1:
                continue

            events.append({
                "time": get_value(row, "TimeCreated"),
                "event_id": event_id,
                "user":get_value(row, "User"),
                "image":get_value(row, "Image"),
                "command_line": get_value(row, "CommandLine"),
                "parent_image": get_value(row, "ParentImage"),
                "parent_command_line": get_value(
                    row, "ParentCommandLine"
                ),
                "process_id": get_value(row, "ProcessId"),
                "process_guid": get_value(row, "ProcessGuid")
            })

    print(f"Total Sysmon events: {sum(event_counts.values())}")
    print(f"Process creation events: {len(events)}")

    print("\n----- SYSMON EVENT SUMMARY -----")

    for event_id, count in sorted(event_counts.items()):
        print(f"Event ID {event_id}: {count}")

    detection_counts = Counter()
    alert_rows = []

    for event in events:

        detections = detect_process_activity(event) 

        for detection in detections:
            detection_counts[detection["Detection"]] += 1

            alert_rows.append({
                "Timestamp": event["time"],
                "Event ID": event["event_id"],
                "User": event["user"],
                "Process ID": event["process_id"],
                "Process GUID": event["process_guid"],
                "Process": event["image"],
                "Command Line": event["command_line"],
                "Parent Process": event["parent_image"],
                "Parent Command Line": event["parent_command_line"],
                "Detection": detection["Detection"],
                "Severity": detection["Severity"],
                "Description": detection["Description"]
            })

    os.makedirs("reports", exist_ok=True)

    fieldnames = [
        "Timestamp",
        "Event ID",
        "User",
        "Process ID",
        "Process GUID",
        "Process",
        "Command Line",
        "Parent Process",
        "Parent Command Line",
        "Detection",
        "Severity",
        "Description"
    ]

    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alert_rows)

    print("\n----- DETECTION SUMMARY -----")

    if detection_counts:
        for name, count in detection_counts.items():
            print(f"{name}: {count}")

    else:
        print("No matching detection rules triggered.")

    print(f"\nTotal alerts generated: {len(alert_rows)}")
    print(f"Report saved to: {OUTPUT_FILE}")
    print("\n===== SYSMON ANALYSIS COMPLETE =====")


if __name__ == "__main__":
    main()