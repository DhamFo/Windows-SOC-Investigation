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
- **2026-12-29 10:13:32** -Special privileges assigned MEDIUM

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
- **2026-12-29 10:15:50** -User added to a security group HIGH
- **2026-12-29 10:16:30** -PowerShell encoded command detected HIGH

### Investigation conclusion

Critical suspicious activity. Immediate manual investigation recommended.

