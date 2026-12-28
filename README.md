# Splunk False-Positive Alert Tuning Lab (L1/L2 SOC)

A practical **SIEM detection engineering and alert-tuning lab** demonstrating how an L1/L2 SOC Analyst reduces alert fatigue by refactoring noisy **Splunk SPL** correlation rules into high-fidelity, actionable detections—mapped directly to the **MITRE ATT&CK** framework.

---

## 🎯 Objectives
* Reduce **alert fatigue** by filtering out legitimate administrative, service-account, and automated noise.
* Compare **Before (Noisy)** vs. **After (Tuned)** Splunk SPL queries across **5** common Windows, network, and IAM scenarios.
* Map each detection rule to **MITRE ATT&CK** tactics and techniques for structured triage.
* Document clear **False Positive Root Causes** and **Validation Steps** before closing or escalating alerts.

---

## 🛠️ Tuning Lab Summary (5 Detection Scenarios)

| # | Detection Rule | MITRE ATT&CK | Primary False-Positive Noise | Key Tuning Logic Applied |
|---|---|---|---|---|
| 1 | **Brute-Force Login Detection** | `T1110` (Brute Force) | Service accounts, mistyped passwords on SSO, vulnerability scanners | Threshold (`>= 5` failures in `5m`), exclude known scanner IPs & machine accounts (`*$`) |
| 2 | **Suspicious PowerShell Execution** | `T1059.001` (PowerShell) | Legitimate IT admin scripts & SCCM/Intune deployments | Filter for encoded/suspicious flags (`-enc`, `IEX`, `DownloadString`), exclude signed IT automation paths |
| 3 | **Admin Group Privilege Escalation** | `T1098` (Account Manipulation) | Approved IAM provisioning / scheduled AD sync jobs | Exclude authorized IAM service accounts & correlate with approved change windows |
| 4 | **Suspicious Scheduled Task Creation** | `T1053.005` (Scheduled Task) | Routine OS updates, browser updaters, endpoint agents | Focus on tasks spawning from user-writable paths (`\AppData\`, `\Temp\`, `\Users\Public\`) |
| 5 | **Internal Port Scanning Activity** | `T1046` (Network Service Discovery) | Internal network monitors (PRTG/Nagios) & Nessus scanners | Filter out allowlisted scanner subnets & alert on `dc(dest_port) > 25` within `2m` |

---

## 🔍 Detailed Before vs. After SPL Rules

### 1. Brute-Force Login Detection (`T1110`)
* **Problem:** Triggers on single mistyped passwords, expired service accounts, and computer accounts.
* **Before (Noisy):**
  ```spl
  index=windows EventCode=4625
  | stats count by src_ip, user
  ```
* **After (Tuned):**
  ```spl
  index=windows EventCode=4625 NOT user="*$" NOT src_ip IN ("10.0.10.5", "10.0.10.6")
  | bin _time span=5m
  | stats count as failed_attempts, dc(user) as target_users by _time, src_ip, user
  | where failed_attempts >= 5
  | sort - failed_attempts
  ```
* **Why It Works:** Removes machine accounts (`*$`) and allowlisted vulnerability scanners, then groups failures into a 5-minute window so only sustained brute-force attempts fire.

---

### 2. Suspicious PowerShell Execution (`T1059.001`)
* **Problem:** Fires on every routine PowerShell script run by IT support or endpoint management tools.
* **Before (Noisy):**
  ```spl
  index=windows EventCode=4688 New_Process_Name="*powershell.exe"
  | table _time, host, user, Process_Command_Line
  ```
* **After (Tuned):**
  ```spl
  index=windows EventCode=4688 New_Process_Name="*powershell.exe"
  (Process_Command_Line="*-enc*" OR Process_Command_Line="*-encodedcommand*" OR Process_Command_Line="*DownloadString*" OR Process_Command_Line="*IEX*" OR Process_Command_Line="*-w hidden*")
  NOT Process_Command_Line="*C:\\Program Files\\*"
  | table _time, host, user, Parent_Process_Name, Process_Command_Line
  ```
* **Why It Works:** Narrows alerting to obfuscated or download-and-execute indicators commonly used by attackers, while suppressing standard scripts running from `Program Files`.

---

### 3. Admin Group Privilege Escalation (`T1098`)
* **Problem:** Triggers daily during automated HR onboarding and IAM syncs.
* **Before (Noisy):**
  ```spl
  index=windows EventCode=4728 OR EventCode=4732
  | table _time, Target_Account_Name, Subject_Account_Name, Group_Name
  ```
* **After (Tuned):**
  ```spl
  index=windows (EventCode=4728 OR EventCode=4732)
  Group_Name IN ("Domain Admins", "Administrators", "Enterprise Admins")
  NOT Subject_Account_Name IN ("svc_iam_sync", "svc_ad_provision")
  | table _time, host, Subject_Account_Name, Target_Account_Name, Group_Name
  ```
* **Why It Works:** Monitors only high-privilege security groups and excludes documented IAM provisioning service accounts, surfacing unauthorized privilege changes immediately.

---

### 4. Suspicious Scheduled Task Creation (`T1053.005`)
* **Problem:** Normal OS maintenance and browser updaters create dozens of scheduled tasks every hour.
* **Before (Noisy):**
  ```spl
  index=windows EventCode=4698
  | table _time, host, user, Task_Name
  ```
* **After (Tuned):**
  ```spl
  index=windows EventCode=4698
  (Task_Content="*\\AppData\\*" OR Task_Content="*\\Temp\\*" OR Task_Content="*\\Users\\Public\\*" OR Task_Content="*powershell*" OR Task_Content="*cmd.exe*")
  | table _time, host, user, Task_Name, Task_Content
  ```
* **Why It Works:** Ignores benign vendor updaters in `Program Files` / `System32` and isolates persistence attempts executing from user-writable directories or command interpreters.

---

### 5. Internal Port Scanning Activity (`T1046`)
* **Problem:** Internal monitoring tools and authorized vulnerability scanners flood the SIEM with multi-port connection events.
* **Before (Noisy):**
  ```spl
  index=firewall action=blocked
  | stats count by src_ip, dest_ip, dest_port
  ```
* **After (Tuned):**
  ```spl
  index=firewall action=blocked NOT src_ip IN ("10.0.20.10", "10.0.20.11")
  | bin _time span=2m
  | stats dc(dest_port) as unique_ports, values(dest_port) as sample_ports by _time, src_ip, dest_ip
  | where unique_ports > 25
  | sort - unique_ports
  ```
* **Why It Works:** Suppresses known monitoring/scanner hosts and requires hitting more than `25` distinct ports within `2` minutes before flagging potential lateral reconnaissance.

---

## ✅ SOC Alert Tuning Checklist
* Document **business justification** for every excluded IP, user, or service account.
* Store allowlists in **Splunk Lookup Tables (`.csv`)** rather than hardcoding values in production.
* Test tuned queries in **Report/Dry-Run mode** before replacing active alerts to avoid blind spots.
* Tag every production alert with its **MITRE ATT&CK ID** and **Severity (Low / Medium / High)**.
* Schedule quarterly reviews of all exclusions to prevent stale rules.

---

## 🧰 Tools & Frameworks Referenced
* **Splunk (SPL)** – Search Processing Language, event correlation, thresholding & alert tuning
* **Windows Security Event Logs** – Event IDs `4625`, `4688`, `4698`, `4728`, `4732`
* **Firewall Traffic Logs** – Network reconnaissance & lateral movement detection
* **MITRE ATT&CK Framework** – Detection coverage mapping
---

---

## 📊 Sample Dataset & Verified Splunk Cloud Results

This lab includes a mock dataset ([`sample_logs.csv`](sample_logs.csv)) containing **41** realistic Windows Security and firewall log events (**6** benign false-positive events + **35** malicious true-positive events across the 5 scenarios, including **26** unique blocked destination ports within a 2-minute window for T1046).

| Metric | Before Tuning (Noisy) | After Tuning (Tuned) | Impact |
|---|---|---|---|
| **Total Events Evaluated** | 41 events | 41 events | Full coverage maintained |
| **Benign / False-Positive Alerts** | 6 false alerts | 0 false alerts | **100% noise reduction** on sample dataset |
| **True-Positive Threats Caught** | 35 events | 35 events (port scan triggers at `26` unique ports) | **0% missed detections** |

> *Note: Numbers above reflect exact test counts against the included 41-row [`sample_logs.csv`](sample_logs.csv) file verified in Splunk Cloud.*

---

## 🖼️ Splunk Cloud Proof of Work

### 1. Data Imported (`sample_logs.csv`)
![Splunk Data Imported](data_imported.png)

### 2. Before Tuning (Noisy Port Scan Query — 27 Rows)
![Before Tuning Results](brfore_tuning.png)

### 3. After Tuning (High-Fidelity Alert — 26 Unique Ports Triggered)
![After Tuning Results](after_tuning.png)

### 4. Saved Scheduled Alert (`SOC - Internal Port Scan Detected (T1046)`)
![Triggered Alert Configuration](alert_triggered.png)
> ---
Built by **Jeevan K**
