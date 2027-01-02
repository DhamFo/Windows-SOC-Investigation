"""
================== WINDOWS LOG EVENT SAMPLE GENERATEOR WITHOUT SYSMON ===================

import csv
import random
from datetime import datetime, timedelta

OUTPUT_FILE = "data/sample_security_events.csv"

def generate_events():
    events = []
    base_time = datetime(2026, 12, 29, 9, 0, 0)

    normal_users = ["alice", "bob", "james"]
    normal_ips = ["192.168.1.10", "192.168.1.14", "192.168.1.22"]

    for i in range(25):

        t = base_time + timedelta(minutes=random.randint(0, 120))
        user = random.choice(normal_users)
        ip = random.choice(normal_ips)

        events.append([t.strftime("%Y-%m-%d %H:%M:%S"), 4624, user, ip, "2", "winlogon.exe", "An account was successfully logged on."])
        events.append([(t + timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S"), 4634, user, ip, "2", "-", "An account was logged off."])

    attack_ip = "208.0.113.45"
    attack_time = datetime(2026, 12, 29, 10, 12, 0)

    for i in range(5):
        t = attack_time + timedelta(seconds=i * 15)
        events.append([t.strftime("%Y-%m-%d %H:%M:%S"), 4625, "admin", attack_ip, "10", "-", "An account failed to log on. Bad password."])

    t_login = attack_time + timedelta(seconds=90)
    events.append([t_login.strftime("%Y-%m-%d %H:%M:%S"), 4624, "admin", attack_ip, "10", "winlogon.exe", "An account was successfully logged on via RDP."])
    events.append([(t_login + timedelta(seconds=2)).strftime("%Y-%m-%d %H:%M:%S"), 4672, "admin", attack_ip, "10", "-", "Special privileges assigned to new logon."])

    t_create = t_login + timedelta(minutes=2)
    events.append([t_create.strftime("%Y-%m-%d %H:%M:%S"), 4720, "svc_backup", "LOCAL", "-", "net.exe", "A user account was created by admin."])
    events.append([(t_create + timedelta(seconds=20)).strftime("%Y-%m-%d %H:%M:%S"), 4732, "svc_backup", "LOCAL", "-", "net.exe", "Member added to security-enabled local group: Administrators."])

    t_exec = t_create + timedelta(minutes=1)
    events.append([t_exec.strftime("%Y-%m-%d %H:%M:%S"), 4688, "svc_backup", "LOCAL", "-", "powershell.exe -enc UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwA=", "A new process has been created."])

    events.sort(key=lambda x: x[0])

    with open(OUTPUT_FILE, "w", newline="") as f:
        writer = csv.writer(f)

        writer.writerow(["TimeCreated", "EventID", "AccountName", "SourceIP", "LogonType", "ProcessName", "Message"])
        writer.writerows(events)

    print(f"Generated {len(events)} events in {OUTPUT_FILE}")

if __name__ == "__main__":
    generate_events()"""


import csv
import random
import uuid

from datetime import datetime, timedelta

OUTPUT_FILE = "data/sample_sysmon_events.csv"

COMPUTER = "DESKTOP-SOC01"

HEADERS = [
    "TimeCreated",
    "EventID",
    "EventType",
    "Computer",
    "User",
    "ProcessGuid",
    "ProcessId",
    "Image",
    "CommandLine",
    "ParentImage",
    "ParentCommandLine",
    "SourceIP",
    "DestinationIP",
    "DestinationPort",
    "Protocol",
    "TargetFilename"
]


def generate_guid():
    return "{" + str(uuid.uuid4()) + "}"


def add_event(
    events,
    timestamp,
    event_id,
    user,
    process_guid,
    process_id,
    image,
    command_line="",
    parent_image="",
    parent_command_line="",
    source_ip="",
    destination_ip="",
    destination_port="",
    protocol="",
    target_filename=""
):

    event_types = {
        1: "Process Create",
        3: "Network Connection",
        11: "File Create",
        22: "DNS Query"
    }

    events.append({
        "TimeCreated": timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        "EventID": event_id,
        "EventType": event_types[event_id],
        "Computer": COMPUTER,
        "User": user,
        "ProcessGuid": process_guid,
        "ProcessId": process_id,
        "Image": image,
        "CommandLine": command_line,
        "ParentImage": parent_image,
        "ParentCommandLine": parent_command_line,
        "SourceIP": source_ip,
        "DestinationIP": destination_ip,
        "DestinationPort": destination_port,
        "Protocol": protocol,
        "TargetFilename": target_filename
    })


def generate_normal_events(events, base_time):

    users = ["alice", "bob", "james"]

    processes = [
        {
            "image": r"C:\Windows\System32\notepad.exe",
            "command": "notepad.exe",
            "parent": r"C:\Windows\explorer.exe"
        },
        {
            "image": r"C:\Windows\System32\calc.exe",
            "command": "calc.exe",
            "parent": r"C:\Windows\explorer.exe"
        },
        {
            "image": r"C:\Program Files\Browser\browser.exe",
            "command": "browser.exe",
            "parent": r"C:\Windows\explorer.exe"
        }
    ]

    for _ in range(30):

        timestamp = base_time + timedelta(
            seconds=random.randint(0, 3600)
        )

        user = random.choice(users)
        process = random.choice(processes)

        process_guid = generate_guid()
        process_id = random.randint(2000, 9000)

        add_event(
            events,
            timestamp,
            1,
            user,
            process_guid,
            process_id,
            process["image"],
            process["command"],
            process["parent"],
            "explorer.exe"
        )

        # Normal browser network activity
        if "browser.exe" in process["image"]:

            add_event(
                events,
                timestamp + timedelta(seconds=3),
                3,
                user,
                process_guid,
                process_id,
                process["image"],
                process["command"],
                process["parent"],
                "explorer.exe",
                "192.168.1.10",
                "93.184.216.34",
                443,
                "tcp"
            )

            add_event(
                events,
                timestamp + timedelta(seconds=5),
                22,
                user,
                process_guid,
                process_id,
                process["image"],
                process["command"],
                process["parent"],
                "explorer.exe",
                destination_ip="93.184.216.34"
            )


def generate_suspicious_chain(events, base_time):

    user = "DESKTOP-SOC01\\alice"

    # Process GUIDs
    word_guid = generate_guid()
    powershell_guid = generate_guid()

    word_pid = 4100
    powershell_pid = 5200

    attack_time = base_time + timedelta(minutes=20)

    # STEP 1: WINWORD process
    add_event(
        events,
        attack_time,
        1,
        user,
        word_guid,
        word_pid,
        r"C:\Program Files\Microsoft Office\WINWORD.EXE",
        "WINWORD.EXE document.docx",
        r"C:\Windows\explorer.exe",
        "explorer.exe"
    )

    # STEP 2: PowerShell launched by WINWORD
    add_event(
        events,
        attack_time + timedelta(seconds=5),
        1,
        user,
        powershell_guid,
        powershell_pid,
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        'powershell.exe -NoProfile -Command "Get-Date"',
        r"C:\Program Files\Microsoft Office\WINWORD.EXE",
        "WINWORD.EXE document.docx"
    )

    # STEP 3: Outbound network connection
    add_event(
        events,
        attack_time + timedelta(seconds=10),
        3,
        user,
        powershell_guid,
        powershell_pid,
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        'powershell.exe -NoProfile -Command "Get-Date"',
        r"C:\Program Files\Microsoft Office\WINWORD.EXE",
        "WINWORD.EXE document.docx",
        "192.168.1.50",
        "203.0.113.45",
        443,
        "tcp"
    )

    # STEP 4: DNS query
    add_event(
        events,
        attack_time + timedelta(seconds=15),
        22,
        user,
        powershell_guid,
        powershell_pid,
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        'powershell.exe -NoProfile -Command "Get-Date"',
        r"C:\Program Files\Microsoft Office\WINWORD.EXE",
        "WINWORD.EXE document.docx",
        destination_ip="203.0.113.45"
    )

    # STEP 5: File creation
    add_event(
        events,
        attack_time + timedelta(seconds=20),
        11,
        user,
        powershell_guid,
        powershell_pid,
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        'powershell.exe -NoProfile -Command "Get-Date"',
        r"C:\Program Files\Microsoft Office\WINWORD.EXE",
        "WINWORD.EXE document.docx",
        target_filename=r"C:\Users\alice\AppData\Local\Temp\sample_output.txt"
    )


def save_events(events):

    events.sort(
        key=lambda event: event["TimeCreated"]
    )

    with open(
        OUTPUT_FILE,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=HEADERS
        )

        writer.writeheader()
        writer.writerows(events)

    print("\n===== SYSMON LOG GENERATOR =====")

    print(f"Generated events: {len(events)}")

    print(f"Output file: {OUTPUT_FILE}")

    print("\nEvent summary:")

    for event_id in sorted(set(
        event["EventID"] for event in events
    )):

        count = sum(
            1 for event in events
            if event["EventID"] == event_id
        )

        print(f"Event ID {event_id}: {count}")


def generate_events():

    events = []

    base_time = datetime(2026, 12, 29, 9, 0, 0)

    # Generate normal activity
    generate_normal_events(events, base_time)

    # Generate correlated suspicious activity
    generate_suspicious_chain(events, base_time)

    # Save CSV
    save_events(events)


if __name__ == "__main__":

    generate_events()

