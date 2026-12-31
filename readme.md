# Windows SOC Investigation

A hands-on cybersecurity project focused on collecting, analysing and investigating Windows Security Event Logs using PowerShell and Python.

The objective is to develop practical SOC Analyst skills by identifying suspicious login activity, correlating security events, investigating account-related activities and detecting potentially malicious behaviour.

## Project Objectives

- Collect Windows Security Event Logs from a local Windows system.
- Analyse authentication and account activity.
- Detect repeated failed login attempts.
- Identify distributed brute-force attacks.
- Detect password spraying attempts.
- Correlate failed and successful login events.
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
- Windows Security Auditing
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
| 4688 | Process Creation |
| 4720 | User Account Created |
| 4732 | User Added to Security Group |
| 4740 | Account Locked Out |

The collection script supports configurable collection periods using the `-Days` parameter.

Collected information includes:
- Timestamp
- Event ID
- Event type
- Account name
- Source IP address
- Workstation name
- Logon type
- Subject username
- Process name
- Command-line information (when Windows auditing is configured to capture it)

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

### 4. Advanced Detection and Correlation

Implemented advanced detection logic to identify suspicious authentication patterns and correlate multiple security events.

**Detection capabilities:**

**A. Brute-Force Detection**
- Identifies repeated failed login attempts against an account from the same IP address.
- Detects attempts exceeding the configured threshold within a time window.

**B. Distributed Brute-Force Detection**
- Identifies multiple IP addresses targeting the same account.
- Detects suspicious authentication activity originating from different sources.

**C. Password Spraying Detection**
- Identifies a single IP address attempting authentication against multiple accounts.
- Detects potential password spraying behaviour.

**D. Successful Login Correlation**
- Correlates failed login attempts with subsequent successful login events.
- Generates a critical alert when a successful login follows repeated failures.

**E. Account and Privilege Monitoring**
- Detects new user account creation.
- Detects security group membership changes.
- Identifies special privilege assignments.
- Detects account lockout events.

**F. Suspicious Process Execution**
- Investigates Windows process creation events.
- Identifies PowerShell executions containing encoded command indicators when command-line auditing is available.

### Detection Configuration

| Setting | Value |
|---|---|
| Failed login threshold | 3 attempts |
| Detection window | 5 minutes |
| Correlation window | 10 minutes |
| Distributed brute-force threshold | 3 IP addresses |
| Password spraying threshold | 5 accounts |

These thresholds are initial detection rules and can be adjusted according to the environment.

### Feature 5 – MITRE ATT&CK Mapping

Integrated the MITRE ATT&CK framework into the Windows SOC Log Analyser to associate detected suspicious activities with known adversary techniques.

**Implemented functionality:**
- Maps brute-force attacks to MITRE ATT&CK techniques.
- Identifies password spraying activity.
- Maps suspicious successful logins to Valid Accounts.
- Maps account creation and group membership changes.
- Identifies encoded PowerShell execution.
- Associates alerts with MITRE tactics, techniques and sub-techniques.
- Includes technique IDs and sub-technique IDs in security alerts.
- Marks unsupported mappings as Unmapped rather than making unsupported assumptions.

**MITRE techniques covered:**

| Detection | Technique ID |
|---|---|
| Brute Force | T1110.001 |
| Distributed Brute Force | T1110.001 |
| Password Spraying | T1110.003 |
| Successful Login After Failures | T1078 |
| Account Creation | T1136 |
| Group Membership Change | T1098.007 |
| Encoded PowerShell | T1059.001 |

**MITRE information included:**
- Tactic
- Technique
- Technique ID
- Sub-technique
- Sub-technique ID

---

### Feature 6 – Incident Timeline Generation

Implemented automated incident timeline generation to help investigate suspicious Windows security activities chronologically.

**Implemented functionality:**
- Collects Windows security events related to detected incidents.
- Correlates events using account names and source IP addresses.
- Includes contextual events from 10 minutes before and after an incident.
- Sorts collected events chronologically.
- Classifies events as SUSPICIOUS or CONTEXT.
- Associates timeline events with incident IDs.
- Exports investigation timelines into CSV format.

**Timeline CSV fields:**
- Incident ID
- Timestamp
- Event ID
- Event Type
- Account
- Source IP
- Process Name
- Logon Type
- Message
- Classification

**Generated output:**

`reports/sample_incident_timeline.csv`

`reports/real_incident_timeline.csv` (when using the real dataset, if configured)

These timelines help security analysts understand the sequence of events surrounding suspicious activities and support incident investigation.

## Feature 5 – Automated Incident Reporting

Implemented an automated incident reporting system that generates structured security incident reports from detected Windows security events.

### Key Features

- **Automated Report Generation:** Automatically generates incident reports after security analysis.
- **Executive Summary:** Displays the total number of detected incidents.
- **Risk Assessment:** Includes incident risk scores and severity classifications (Critical, High, Medium and Low).
- **Incident Details:** Displays incident IDs, affected accounts, first seen, last seen and related alerts.
- **MITRE ATT&CK Integration:** Includes mapped tactics, techniques, technique IDs and sub-techniques.
- **Investigation Recommendations:** Provides recommendations based on incident severity.
- **HTML Reporting:** Generates browser-based interactive incident reports.
- **Separate Frontend Files:** Uses separate HTML, CSS and JavaScript files for report presentation.
- **Sample and Real Reports:** Supports automated report generation for both sample and real Windows security event datasets.

### Generated Reports

Reports are automatically saved in the `reports/` directory.

| File | Description |
|---|---|
| `sample_incident_report.md` | Sample Markdown incident report |
| `real_incident_report.md` | Real-data Markdown incident report |
| `sample_incident_report.html` | Sample HTML incident report |
| `real_incident_report.html` | Real-data HTML incident report |
| `sample_incident_data.js` | Sample incident data for frontend |
| `real_incident_data.js` | Real incident data for frontend |

### Frontend Structure

```text
web/
├── style.css
└── report.js
```

- `style.css` – Provides dark-themed styling and responsive report layout.
- `report.js` – Dynamically displays incident information, severity statistics, MITRE ATT&CK mappings and recommendations.

### How to Run

**Analyse sample security events:**

```bash
python script/analyze_logs.py data/sample_security_events.csv
```

**Analyse real Windows security events:**

```bash
python script/analyze_logs.py data/real_security_events.csv
```

Open the generated HTML report in a web browser to view the incident details.

### Technologies Used

- Python
- HTML5
- CSS3
- JavaScript
- CSV
- JSON
- MITRE ATT&CK Framework

### Outcome

Successfully implemented automated security incident reporting with Markdown and HTML report generation, severity-based risk summaries, MITRE ATT&CK mapping and investigation recommendations.

## How to Run

### Requirements

- Windows 10/11
- Python 3 installed
- PowerShell
- Administrator access for collecting Security Event Logs
- Appropriate Windows audit policies enabled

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

### Step 4: Configure Windows Security Auditing

Open PowerShell as Administrator.

Enable process creation auditing:

```powershell
auditpol /set /subcategory:"Process Creation" /success:enable
```

To capture process command-line information, enable:

`Computer Configuration → Administrative Templates → System → Audit Process Creation → Include command line in process creation events`

### Step 5: Collect real Windows Security Events

Open PowerShell as Administrator from the project directory.

```powershell
.\powershell\investigate.ps1
```

To collect events from the last 30 days:

```powershell
.\powershell\investigate.ps1 -Days 30
```

### Step 6: Analyse locally collected Windows events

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
- [x] Event ID Counting and Statistics
- [x] Repeated Failed Login Detection
- [x] Successful Login Correlation
- [x] Account and Privilege Activity Detection
- [x] Synthetic and Real CSV Compatibility
- [x] Advanced Brute-Force Detection
- [x] Distributed Brute-Force Detection
- [x] Password Spraying Detection
- [x] Advanced Authentication Correlation
- [x] Suspicious Process Execution Detection

## Future Improvements

- [ ] Windows incident timeline generation
- [ ] Automated incident report generation
- [ ] Risk scoring and alert prioritisation
- [ ] Security dashboard
- [ ] MITRE ATT&CK mapping
- [ ] Improved detection accuracy and false-positive reduction

## Disclaimer

This project is developed for educational and cybersecurity learning purposes. Detection alerts indicate potentially suspicious activity and require further investigation before confirming an incident.

Real Windows Security Event Logs are used only for local investigation. Synthetic datasets are used for public demonstrations.