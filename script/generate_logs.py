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
    generate_events()