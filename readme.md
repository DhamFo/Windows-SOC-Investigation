# Windows SOC Investigation

A hands-on cybersecurity project focused on collecting, analysing and investigating Windows Security Event Logs using PowerShell and Python.

The objective is to develop practical SOC Analyst skills by identifying suspicious login activity, investigating account-related events and detecting potentially malicious behaviour.

## Project Objectives

- Collect Windows Security Event Logs from a local Windows system.
- Analyse authentication and account activity.
- Detect repeated failed login attempts.
- Identify successful logins following repeated failures.
- Investigate privileged account activity.
- Detect suspicious account creation and group membership changes.
- Identify potentially suspicious PowerShell process execution.
- Generate synthetic security events for safe testing.

## Project Structure

```text
windows-soc-investigation/
│
├── data/
│   ├── sample_security_events.csv
│   └── (local Windows event data - not uploaded)
│
├── powershell/
│   └── investigate.ps1
│
├── reports/
│   └── incident_report.md
│
├── script/
│   ├── analyze_logs.py
│   └── generate_logs.py
│
├── .gitignore
└── README.md
```

## Technologies Used

- Windows 10/11
- PowerShell
- Python 3
- CSV
- Windows Event Viewer
- Git and GitHub

## Features Implemented

### 1. Windows Security Event Collection

Created a PowerShell script (`investigate.ps1`) to collect Windows Security Event Logs.

Currently collected Event IDs:

| Event ID | Description |
|---|---|
| 4624 | Successful Logon |
| 4625 | Failed Logon |
| 4634 | Logoff |
| 4672 | Special Privileges Assigned |
| 4740 | Account Locked Out |

The collection script supports configurable collection periods using the `-Days` parameter.

### 2. Synthetic Security Event Generation

Created `generate_logs.py` to generate simulated Windows security events for testing.

The generated dataset includes:

- Normal login and logout activity.
- Repeated failed login attempts.
- Successful login following failed attempts.
- Special privilege assignment.
- New user account creation.
- Administrator group membership changes.
- PowerShell process execution with an encoded command.

Synthetic data allows testing without exposing real Windows security information.

### 3. Python Security Log Analysis

Created `analyze_logs.py` to automatically process Windows Security Event CSV files.

Implemented detection capabilities:

- Event ID counting and statistics.
- Repeated failed login detection.
- Successful login following repeated failures.
- New user account creation detection.
- Security group membership change detection.
- Special privilege assignment detection.
- Account lockout detection.
- Encoded PowerShell command detection.

Detection configuration:

| Setting | Value |
|---|---|
| Failed login threshold | 3 attempts |
| Detection window | 5 minutes |
| Correlation window | 10 minutes |

The analyser supports both synthetic and locally collected Windows CSV formats.

## How to Run

### Requirements

- Windows 10/11
- Python 3 installed
- PowerShell
- Access to Windows Security Event Logs

### Step 1: Clone the repository

```bash
git clone YOUR_REPOSITORY_URL
cd windows-soc-investigation
```

### Step 2: Generate synthetic security events

```bash
python script/generate_logs.py
```

### Step 3: Analyse synthetic events

```bash
python script/analyze_logs.py
```

### Step 4: Collect real Windows Security Events

Open PowerShell as Administrator.

```powershell
.\powershell\investigate.ps1
```

To collect events from the last 30 days:

```powershell
.\powershell\investigate.ps1 -Days 30
```

### Step 5: Analyse locally collected Windows events

```bash
python script/analyze_logs.py data/real_security_event.csv
```

The real Windows event CSV is stored locally and must not be uploaded to GitHub.

## Privacy and Security

This project uses real Windows Security Event Logs for local investigation.

To protect personal and system information:

- Actual Windows security logs are excluded from GitHub.
- Local investigation reports are excluded unless sanitized.
- Synthetic datasets are used for public demonstrations.
- No personal usernames, workstation details or private IP information from real logs should be published.

## Current Project Status

- [x] Windows Security Event Collection using PowerShell
- [x] Synthetic Security Event Generation
- [x] Python Security Log Analysis
- [x] Repeated Failed Login Detection
- [x] Successful Login Correlation
- [x] Account and Privilege Activity Detection
- [x] Synthetic and Real CSV Compatibility

## Future Improvements

- [ ] Advanced brute-force detection
- [ ] Detection of multiple attacking IP addresses
- [ ] Advanced event correlation
- [ ] Windows incident timeline generation
- [ ] Automated incident report generation
- [ ] Security dashboard
- [ ] MITRE ATT&CK mapping

## Disclaimer

This project is developed for educational and cybersecurity learning purposes. Detection alerts indicate potentially suspicious activity and require further investigation before confirming an incident.