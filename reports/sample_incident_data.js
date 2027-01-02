window.INCIDENT_DATA = {
    "generated_at": "2027-01-02 11:59:57",
    "total_incidents": 2,
    "incidents": [
        {
            "id": "INC-001",
            "account": "admin",
            "score": 70,
            "severity": "HIGH",
            "first_seen": "2026-12-29 10:12:30",
            "last_seen": "2026-12-29 10:13:32",
            "alerts": [
                {
                    "types": "brute_force",
                    "severity": "HIGH",
                    "account": "admin",
                    "ip": "208.0.113.45",
                    "time": "2026-12-29 10:12:30",
                    "description": "3 failed logins against admin from 208.0.113.45",
                    "mitre_tactic": "Credential Access",
                    "mitre_technique": "Brute Force",
                    "mitre_technique_id": "T1110",
                    "mitre_sub_technique": "Password Guessing",
                    "mitre_sub_technique_id": "T1110.001"
                },
                {
                    "types": "successful_login_after_failures",
                    "severity": "CRITICAL",
                    "account": "admin",
                    "ip": "208.0.113.45",
                    "time": "2026-12-29 10:13:30",
                    "description": "Successful login after 5 failed attempts",
                    "mitre_tactic": "Initial Access",
                    "mitre_technique": "Valid Accounts",
                    "mitre_technique_id": "T1078",
                    "mitre_sub_technique": "Not specified",
                    "mitre_sub_technique_id": "N/A"
                },
                {
                    "types": "special_privileges",
                    "severity": "MEDIUM",
                    "account": "admin",
                    "ip": "208.0.113.45",
                    "time": "2026-12-29 10:13:32",
                    "description": "Special privileges assigned",
                    "mitre_tactic": "Unmapped",
                    "mitre_technique": "Not Mapped",
                    "mitre_technique_id": "N/A",
                    "mitre_sub_technique": "N/A",
                    "mitre_sub_technique_id": "N/A"
                }
            ]
        },
        {
            "id": "INC-002",
            "account": "svc_backup",
            "score": 75,
            "severity": "CRITICAL",
            "first_seen": "2026-12-29 10:15:30",
            "last_seen": "2026-12-29 10:16:30",
            "alerts": [
                {
                    "types": "account_created",
                    "severity": "HIGH",
                    "account": "svc_backup",
                    "ip": "LOCAL",
                    "time": "2026-12-29 10:15:30",
                    "description": "New user account created",
                    "mitre_tactic": "Persistence",
                    "mitre_technique": "Create Account",
                    "mitre_technique_id": "T1136",
                    "mitre_sub_technique": "Not specified",
                    "mitre_sub_technique_id": "N/A"
                },
                {
                    "types": "group_membership_change",
                    "severity": "HIGH",
                    "account": "svc_backup",
                    "ip": "LOCAL",
                    "time": "2026-12-29 10:15:50",
                    "description": "User added to a security group",
                    "mitre_tactic": "Persistence, Privilege Escalation",
                    "mitre_technique": "Account Manipulation",
                    "mitre_technique_id": "T1098",
                    "mitre_sub_technique": "Additional Local or Domain Groups",
                    "mitre_sub_technique_id": "T1098.007"
                },
                {
                    "types": "encoded_powershell",
                    "severity": "HIGH",
                    "account": "svc_backup",
                    "ip": "LOCAL",
                    "time": "2026-12-29 10:16:30",
                    "description": "PowerShell encoded command detected",
                    "mitre_tactic": "Execution",
                    "mitre_technique": "Command and Scripting Interpreter",
                    "mitre_technique_id": "T1059",
                    "mitre_sub_technique": "PowerShell",
                    "mitre_sub_technique_id": "T1059.001"
                }
            ]
        }
    ]
};