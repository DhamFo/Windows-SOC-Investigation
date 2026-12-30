# Windows SOC Incident Investigation

Total incidents: 3

---

- Account: admin
- Risk score: 35/100
- Severity: MEDIUM
- First seen: 2026-12-29 10:12:30
- Last seen: 2026-12-29 10:13:32
- Related alerts: 2

### Investigation timeline

- **2026-12-29 10:12:30** -3 failed logins against admin from 208.0.113.45 HIGH
  - MITRE Tactic: Credential Access
  - MITRE Technique: Brute Force
  - Technique ID: T1110
  - Sub-technique: Password Guessing
  - Sub-technique ID: T1110.001

- **2026-12-29 10:13:32** -Special privileges assigned MEDIUM
  - MITRE Tactic: Unmapped
  - MITRE Technique: Not Mapped
  - Technique ID: N/A
  - Sub-technique: N/A
  - Sub-technique ID: N/A


### Investigation conclusion

Suspicious activity requires review.

---

- Account: ('admin', '208.0.113.45')
- Risk score: 35/100
- Severity: MEDIUM
- First seen: 2026-12-29 10:12:30
- Last seen: 2026-12-29 10:12:30
- Related alerts: 1

### Investigation timeline

- **2026-12-29 10:12:30** -Successful login after 3 failed attempts CRITICAL
  - MITRE Tactic: Initial Access
  - MITRE Technique: Valid Accounts
  - Technique ID: T1078
  - Sub-technique: Not specified
  - Sub-technique ID: N/A


### Investigation conclusion

Suspicious activity requires review.

---

- Account: svc_backup
- Risk score: 75/100
- Severity: CRITICAL
- First seen: 2026-12-29 10:15:30
- Last seen: 2026-12-29 10:16:30
- Related alerts: 3

### Investigation timeline

- **2026-12-29 10:15:30** -New user account created HIGH
  - MITRE Tactic: Persistence
  - MITRE Technique: Create Account
  - Technique ID: T1136
  - Sub-technique: Not specified
  - Sub-technique ID: N/A

- **2026-12-29 10:15:50** -User added to a security group HIGH
  - MITRE Tactic: Persistence, Privilege Escalation
  - MITRE Technique: Account Manipulation
  - Technique ID: T1098
  - Sub-technique: Additional Local or Domain Groups
  - Sub-technique ID: T1098.007

- **2026-12-29 10:16:30** -PowerShell encoded command detected HIGH
  - MITRE Tactic: Execution
  - MITRE Technique: Command and Scripting Interpreter
  - Technique ID: T1059
  - Sub-technique: PowerShell
  - Sub-technique ID: T1059.001


### Investigation conclusion

Critical suspicious activity. Immediate manual investigation recommended.

