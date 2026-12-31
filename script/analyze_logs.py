import sys
import csv
from datetime import datetime, timedelta
from collections import Counter, defaultdict

INPUT_FILE = "data/sample_security_events.csv"

FAILED_LOGIN_THERSHOLD = 3
DETECTION_WINDOW = timedelta(minutes=5)
CORRELATION_WINDOW = timedelta(minutes=10)
INCIDENT_GAP = timedelta(minutes=30)

RISK_WEIGHTS = {
    "brute_force": 20,
    "distributed_brute_force": 25,
    "password_spraying": 20,
    "successful_login_after_failures": 35,
    "special_privileges": 15,
    "account_created": 20,
    "group_membership_change": 25,
    "account_lockout": 10,
    "encoded_powershell": 30
}

MITRE_MAPPINGS = {

    "brute_force": {
        "tactic": "Credential Access",
        "technique": "Brute Force",
        "technique_id": "T1110",
        "sub_technique": "Password Guessing",
        "sub_technique_id": "T1110.001"
    },

    "distributed_brute_force": {
        "tactic": "Credential Access",
        "technique": "Brute Force",
        "technique_id": "T1110",
        "sub_technique": "Password Guessing",
        "sub_technique_id": "T1110.001"
    },

    "password_spraying": {
        "tactic": "Credential Access",
        "technique": "Brute Force",
        "technique_id": "T1110",
        "sub_technique": "Password Spraying",
        "sub_technique_id": "T1110.003"
    },

    "successful_login_after_failures": {
        "tactic": "Initial Access",
        "technique": "Valid Accounts",
        "technique_id": "T1078",
        "sub_technique": "Not specified",
        "sub_technique_id": "N/A"
    },

    "account_created": {
        "tactic": "Persistence",
        "technique": "Create Account",
        "technique_id": "T1136",
        "sub_technique": "Not specified",
        "sub_technique_id": "N/A"
    },

    "group_membership_change": {
        "tactic": "Persistence, Privilege Escalation",
        "technique": "Account Manipulation",
        "technique_id": "T1098",
        "sub_technique": "Additional Local or Domain Groups",
        "sub_technique_id": "T1098.007"
    },

    "encoded_powershell": {
        "tactic": "Execution",
        "technique": "Command and Scripting Interpreter",
        "technique_id": "T1059",
        "sub_technique": "PowerShell",
        "sub_technique_id": "T1059.001"
    }
}

EVENT_NAMES = {
    4624: "Successful Login",
    4625: "Failed Login",
    4634: "Logout",
    4672: "Special Privileges Assigned",
    4688: "Process Creation",
    4720: "User Account Created",
    4732: "Group Membership Changed",
    4740: "Account Locked Out"
}

TIMELINE_CONTEXT = timedelta(minutes=10)

def map_mitre_technique(evet_type):

    mapping = MITRE_MAPPINGS.get(evet_type)

    if not mapping:
        return {
            "tactic":"Unmapped",
            "technique":"Not Mapped",
            "technique_id": "N/A",
            "sub_technique": "N/A",
            "sub_technique_id": "N/A"
        }

    return mapping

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

def make_alert(event_type, severity, account, ip, timestamp, description):

    mitre = map_mitre_technique(event_type)
    return{
        "types": event_type,
        "severity": severity,
        "account": account,
        "ip": ip,
        "time": timestamp,
        "description": description,
        "mitre_tactic": mitre["tactic"],
        "mitre_technique": mitre["technique"],
        "mitre_technique_id": mitre["technique_id"],
        "mitre_sub_technique": mitre["sub_technique"],
        "mitre_sub_technique_id": mitre["sub_technique_id"]
    }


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
                alerts.append(make_alert(
                    "brute_force", "HIGH", account, ip, current["time"],
                    f"{len(window_event)} failed logins against {account} from {ip}"
                ))
                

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

            ips = {
                event["ip"] for event in recent
            }

            if len(ips) >= 3:
                alerts.append(make_alert(
                    "distributed_brute_force", "HIGH", account, "", current["time"],
                    f"{len(ips)} IP addresses targeted {account}"
                ))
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
                alerts.append(make_alert(
                    "password_spraying", "HIGH", "", ip, current["time"],
                    f"One IP attempted logins against {len(targeted_accounts)} accounts"
                ))
                break

    # Detect successful login after repeated failures

    for (account, success_ip), successes in successful_events.items():

        account_failures = [
            event 
            for (failed_account, ip), failures in failed_logins.items()
            if failed_account == account
            for event in failures
        ]

        for success in successes:

            previous_failures = [
                event for event in account_failures
                if timedelta(0) <= success["time"] - event["time"] <= CORRELATION_WINDOW
            ]

            if len(previous_failures) >= FAILED_LOGIN_THERSHOLD:
                alerts.append(make_alert(
                    "successful_login_after_failures",
                    "CRITICAL",
                    account,
                    success["ip"],
                    success["time"],
                    f"Successful login after {len(previous_failures)} failed attempts"
                ))
                break

    event_rules = {
        4672: (
            "special_privileges", "MEDIUM",
            "Special privileges assigned"
        ),
        4720: (
            "account_created", "HIGH",
            "New user account created"
        ),
        4732: (
            "group_membership_change", "HIGH",
            "User added to a security group"
        ),
        4740: (
            "account_lockout", "HIGH",
            "Account locked out"
        )
    }

    # Investigate account and privilege changes

    for event in events:

        if event["id"] in event_rules:
            event_type, severity, description = event_rules[event["id"]]

            alerts.append(make_alert(
                event_type, severity, event["account"].lower(), event["ip"], event["time"], description
            ))

        elif event["id"] == 4688:

            process = event["process"].lower()
            command = event["command_line"].lower()

            combined = process + " " + command

            if "powershell" in combined and (
                "-enc" in combined or "-encodedcommand" in combined
            ):
                alerts.append(make_alert(
                    "encoded_powershell", "HIGH", event["account"].lower(), event["ip"], event["time"], "PowerShell encoded command detected"
                ))

    return event_counts, alerts


def calculate_risk(alerts):

    # Count each detection type only once to reduce double counting
    unique_type = {event["types"] for event in alerts}

    score = sum(
        RISK_WEIGHTS.get(event_type, 0) for event_type in unique_type
    )

    return min(score, 100)

def get_severity(score):

    if score >= 75:
        return "CRITICAL"
    elif score >= 50:
        return "HIGH"
    elif score >= 25:
        return "MEDIUM"
    else:
        return "LOW" 

def create_incident(alerts):

    if not alerts:
        return []

    # Group alerts by affected account or source IP.
    # Keep groups separate if their alerts are more than
    # 30 minutes apart.

    groups = []

    sorted_alerts = sorted(alerts, key=lambda alert: alert["time"])

    for alert in sorted_alerts:

        identity = (
            ("account", alert["account"])
            if alert["account"]
            else ("ip", alert["ip"])
        )

        matching_group = None

        for group in reversed(groups):

            if group["identity"] != identity:
                continue
        
            last_time = group["alerts"][-1]["time"]

            if timedelta(0) <= alert["time"] - last_time <= INCIDENT_GAP:
                matching_group = group
                break

        if matching_group:
            matching_group["alerts"].append(alert)

        else:
            groups.append({
                "identity":identity,
                "alerts": [alert]
            })

    incidents = []

    for number, group in enumerate(groups, start=1):
        related_alerts = group["alerts"]
        score = calculate_risk(related_alerts)

        account = next(
            (a["account"] for a in related_alerts if a["account"]),
            "Unknown"
        )

        incidents.append({
            "id": f"INC-{number:03d}",
            "account": account,
            "alerts": related_alerts,
            "score": score,
            "severity":get_severity(score),
            "first_seen": related_alerts[0]["time"],
            "last_seen": related_alerts[-1]["time"]
        })

    return incidents

def generate_incident_timelines(events, incidents):

    import os

    os.makedirs("reports", exist_ok=True)

    filename = "reports/sample_incident_timeline.csv"

    fieldnames = [
        "Incident ID",
        "Timestamp",
        "Event ID",
        "Event Type",
        "Account",
        "Source IP",
        "Process Name",
        "Logon Type",
        "Message",
        "Classification"
    ]

    timeline_rows = []

    for incident in incidents:

        incident_id = incident["id"]

        start_time = (
            incident["first_seen"] - TIMELINE_CONTEXT
        )

        end_time = (
            incident["last_seen"] + TIMELINE_CONTEXT
        )

        # collect accounts and IPs related to this incident


        accounts = {
            alert["account"].lower() for alert in incident["alerts"]
            if alert["account"].lower()
        }

        ips = {
            alert["ip"]
            for alert in incident["alerts"]
            if alert["ip"] and alert["ip"] not in {"-", "LOCAL"}
        }

        # Find related Windows events

        related_events = []

        for event in events:

            if not start_time <= event["time"] <= end_time:
                continue

            account_match = (
                event["account"].lower() in accounts
                if event["account"]
                else False
            )

            ip_match = (
                event["ip"] in ips
                if event["ip"]
                else False
            )

            if account_match or ip_match:
                related_events.append(event)

        # Sort events chronologically

        related_events.sort(key=lambda event: event["time"])

        print(related_events)
        for event in related_events:

            # Check whether the event directly matches an alert

            suspicious = any(
                alert["time"] == event["time"] 
                and(
                    (
                        alert["account"]
                        and alert["account"].lower() == event["account"].lower()
                    )
                    or(
                        alert["ip"] and alert["ip"] == event["ip"]
                    )
                )
                for alert in incident["alerts"]
            )

            classification = (
                "SUSPICIOUS" if suspicious else "CONTEXT"
            )

            timeline_rows.append({
                "Incident ID": incident_id,
                "Timestamp": event["time"].strftime("%Y-%m-%d %H:%M:%S"),
                "Event ID": event["id"],
                "Event Type": EVENT_NAMES.get(event["id"], "other"),
                "Account": event["account"],
                "Source IP": event["ip"],
                "Process Name": event["process"],
                "Logon Type": event["logon_type"],
                "Message": event["message"],
                "Classification": classification
            })

    timeline_rows.sort(key=lambda row: (row["Incident ID"], row["Timestamp"]))

    with open(filename, "w", newline="", encoding="utf-8-sig") as file:
        
        writer = csv.DictWriter(file, fieldnames=fieldnames)

        writer.writeheader()
        writer.writerows(timeline_rows)

    print("\n----- INCIDENT TIMELINE -----")

    print(f"Total timeline events: {len(timeline_rows)}")

    print(f"Timeline saved to: {filename}")

def generate_report(incidents, input_filename):

    import os
    import json
    os.makedirs("reports", exist_ok=True)

    report_type = (
        "real" if "real" in os.path.basename(input_filename).lower()
        else "sample"
    )

    markdown_file = f"reports/{report_type}_incident_report.md"
    html_file = f"reports/{report_type}_incident_report.html"
    data_file = f"reports/{report_type}_incident_data.js"

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    report_data = []

    for incident in incidents:

        alerts = []

        for alert in incident["alerts"]:

            alerts.append({
                "types": alert["types"],
                "severity": alert["severity"],
                "account": alert["account"],
                "ip": alert["ip"],
                "time": alert["time"].strftime("%Y-%m-%d %H:%M:%S"),
                "description": alert["description"],
                "mitre_tactic": alert["mitre_tactic"],
                "mitre_technique": alert["mitre_technique"],
                "mitre_technique_id": alert["mitre_technique_id"],
                "mitre_sub_technique": alert["mitre_sub_technique"],
                "mitre_sub_technique_id": alert["mitre_sub_technique_id"]
            })

        report_data.append({
            "id": incident["id"],
            "account": incident["account"],
            "score": incident["score"],
            "severity": incident["severity"],
            "first_seen": incident["first_seen"].strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "last_seen": incident["last_seen"].strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "alerts": alerts
        })

    with open(data_file, "w", encoding="utf-8") as file:

            file.write("window.INCIDENT_DATA = "
                + json.dumps({
                    "generated_at": generated_at,
                    "total_incidents":len(report_data),
                    "incidents":report_data
                }, indent=4)
                + ";"
            )

    with open(markdown_file, "w", encoding="utf-8") as file:

        file.write("# Windows SOC Automated Incident Report\n\n")
        file.write(f"Generated: {generated_at}\n\n")
        file.write(f"Total incidents: {len(incidents)}\n\n")

        for incident in incidents:

            file.write("---\n\n")
            file.write(f"- Account: {incident['account']}\n")
            file.write(f"- Risk score: {incident['score']}/100\n")
            file.write(f"- Severity: {incident['severity']}\n")
            file.write(f"- First seen: {incident['first_seen']}\n")
            file.write(f"- Last seen: {incident['last_seen']}\n")
            file.write(f"- Related alerts: {len(incident['alerts'])}\n\n")

            file.write("### Detected Activities\n\n")

            for alert in incident["alerts"]:
                file.write(
                    f"- **{alert["time"]}** -"
                    f"{alert["description"]} "
                    f"{alert["severity"]}\n"
                )

                file.write(
                    f"  - MITRE Tactic: {alert['mitre_tactic']}\n"
                    f"  - MITRE Technique: {alert['mitre_technique']}\n"
                    f"  - Technique ID: {alert['mitre_technique_id']}\n"
                    f"  - Sub-technique: {alert['mitre_sub_technique']}\n"
                    f"  - Sub-technique ID: {alert['mitre_sub_technique_id']}\n\n"
                )

            file.write("\n### Recommendations \n\n")

            if incident["severity"] == "CRITICAL":

                file.write(
                    "- Immediately investigate the incident.\n"
                    "- Review affected account activity.\n"
                    "- Consider isolating affected systems.\n"
                )

            elif incident["severity"] == "HIGH":

                file.write(
                    "- Investigate suspicious authentication activity.\n"
                    "- Review account and privilege changes.\n"
                    "- Verify whether the activity was authorized.\n"
                )

            elif incident["severity"] == "MEDIUM":

                file.write(
                    "- Review the detected security activity.\n"
                    "- Monitor the affected account.\n"
                )

            else:
                file.write(
                    "- Continue monitoring the affected account.\n"
                )

            file.write("\n")

    html_content = f""""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Windows SOC Incident Report</title>
    <link rel="stylesheet" href="../web/style.css">
</head>
<body>

    <header>
        <h1>Windows SOC Incident Report</h1>
        <p>Automated Security Incident Analysis</p>
    </header>

    <main>
        <section class="summary">
            <h2>Executive Summary</h2>
            <p id="generated-time"></p>

            <div class="stats">
                <div class="stat-card">
                    <h3>Total Incidents</h3>
                    <p id="total-incidents">0</p>
                </div>

                <div class="stat-card critical">
                    <h3>Critical</h3>
                    <p id="critical-count">0</p>
                </div>

                <div class="stat-card high">
                    <h3>High</h3>
                    <p id="high-count">0</p>
                </div>

                <div class="stat-card medium">
                    <h3>Medium</h3>
                    <p id="medium-count">0</p>
                </div>

                <div class="stat-card low">
                    <h3>Low</h3>
                    <p id="low-count">0</p>
                </div>
            </div>
        </section>

        <section>
            <h2>Incident Details</h2>
            <div id="incident-container"></div>
        </section>
    <main>

    <footer>
        <p>Windows SOC Automated Reporting System</p>
    </footer>

    <script src="{report_type}_incident_data.js"></script>
    <script src="../web/report.js"><script>
</body>
"""

    with open(html_file, "w", encoding="utf-8") as file:
        file.write(html_content)

    print("\n----- AUTOMATED REPORTING -----")
    print(f"Markdown report: {markdown_file}")
    print(f"HTML report: {html_file}")
    print(f"JavaScript data: {data_file}")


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
            print(
                f"{number}. [{alert["severity"]}]"
                f"{alert["description"]}"
            )

    else:
        print("No suspicious patterns detected.")

    incidents = create_incident(alerts)
    generate_incident_timelines(events, incidents)

    print("\n----- INCIDENT INVESTIGATION -----")

    if incidents:

        for incident in incidents:

            print(f"\nIncident ID: {incident['id']}")
            print(f"Account: {incident['account']}")
            print(
                f"Risk Score: {incident['score']}/100"
            )
            print(f"Severity: {incident['severity']}")
            print(
                f"Related Alerts: {len(incident['alerts'])}"
            )
            print(f"First Seen: {incident['first_seen']}")
            print(f"Last Seen: {incident['last_seen']}")

    else:
        print("No incidents generated.")

    generate_report(incidents, filename)

    print("\n===== INVESTIGATION COMPLETE =====")


if __name__ == "__main__":
    main()