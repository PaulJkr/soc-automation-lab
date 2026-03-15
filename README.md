# Python SOC Automation Lab

> Automating Security Operations with Python — replacing manual Bash/PowerShell workflows with intelligent, alert-driven tooling.

---

## Overview

This lab demonstrates how Python can automate core Security Operations Centre (SOC) tasks more effectively than traditional shell scripts. Built and tested on **Kali Linux** against a live **Metasploitable2** target, the toolkit covers the full detection-to-reporting pipeline — including a GUI dashboard that ties everything together.

---

## Repository Structure

```
📁 soc-automation-lab/
 ├── network_scanner.py    ← port scanning + threat detection
 ├── process_monitor.py    ← running process analysis
 ├── log_monitor.py        ← auth.log parsing + brute force detection
 ├── alert_system.py       ← webhook / email / CSV alert dispatcher
 ├── soc_automation.py     ← full CLI pipeline (all 4 modules)
 ├── soc_dashboard.py      ← GUI dashboard (calls all 4 modules)
 ├── README.md
 └── .gitignore            ← excludes .csv / .txt / .json output files
```

> Output files (`.csv`, `.txt`, `.json`) are excluded from Git via `.gitignore` — only source code is committed.

---

## Lab Environment

| Machine | Role | IP |
|---------|------|----|
| Kali Linux | Analyst machine — runs all scripts | 192.168.56.x |
| Metasploitable2 | Vulnerable target | 192.168.56.102 |

> Both VMs run on **VirtualBox Host-Only Adapter** (`192.168.56.0/24`).
> Set both VMs to Host-Only Adapter in VirtualBox → Settings → Network (not NAT).

---

## Installation

```bash
# System dependency
sudo apt install nmap

# Python libraries
pip3 install python-nmap psutil requests colorama
```

---

## Scripts

### 1. `network_scanner.py`
Scans a target IP for open ports using `python-nmap`. Flags brute-force-exposed services (SSH, FTP, Telnet, MySQL, RDP) and known C2/reverse-shell ports (4444, 1234, 31337 etc.). Exports results to CSV and generates an incident report.

```bash
python3 network_scanner.py
# Edit TARGET = "192.168.56.102" before running
```

**Detects:** Open ports · Brute-force targets · C2 ports · Service versions

---

### 2. `process_monitor.py`
Iterates all running processes using `psutil`. Flags suspicious process names (nc, netcat, meterpreter), reverse shell network connections, brute-force outbound activity, and abnormally high CPU usage (possible crypto miners).

```bash
python3 process_monitor.py
```

**Detects:** Reverse shells · Suspicious names · High CPU (miners) · Brute-force tools

---

### 3. `log_monitor.py`
Parses `/var/log/auth.log` using regex. Extracts and classifies SSH failed logins, successful logins, root login attempts, new user creation, sudo escalation, and reverse shell command signatures.

```bash
python3 log_monitor.py
# Optional live mode: set TAIL_MODE = True
```

**Detects:** Brute force (IP counter) · Reverse shell commands · Root logins · New users · Sudo abuse

---

### 4. `alert_system.py`
Central alert dispatcher. Receives findings from any module and routes them by severity to webhook (Slack/Teams), email (SMTP), and a persistent JSON+CSV audit log.

```bash
python3 alert_system.py
```

**Severity routing:**
```
INFO     → logged only
MEDIUM   → logged + webhook
HIGH     → logged + webhook + email
CRITICAL → logged + webhook + email  (immediate escalation)
```

---

### 5. `soc_automation.py`
The full CLI pipeline — orchestrates all four modules in sequence and produces a unified incident report.

```bash
python3 soc_automation.py --target 192.168.56.102 --log /var/log/auth.log

# Optional flags
--skip-scan    Skip network scan phase
--skip-procs   Skip process monitor phase
--skip-logs    Skip log monitor phase
```

---

### 6. `soc_dashboard.py` — GUI Dashboard

A Python `tkinter` GUI that imports and runs all five scripts from a single window with colour-coded output. No changes to the underlying scripts — the dashboard calls their functions directly and displays results live.

```bash
python3 soc_dashboard.py
```

**Architecture — how it works:**

```
soc_dashboard.py  (GUI controller)
      │
      ├── imports ──► network_scanner.py   (unchanged)
      ├── imports ──► process_monitor.py   (unchanged)
      ├── imports ──► log_monitor.py       (unchanged)
      └── imports ──► alert_system.py      (unchanged)
```

The dashboard is a front-end controller, not a replacement. It borrows functions from each script using Python's standard `import` system, runs them in a background thread so the window never freezes, and captures all output into the GUI text box with colour coding.

**Buttons:**

| Button | Runs | Output colour |
|--------|------|---------------|
| `▶ NETWORK SCANNER` | `network_scanner.py` functions | Teal |
| `▶ PROCESS MONITOR` | `process_monitor.py` functions | Purple |
| `▶ LOG MONITOR` | `log_monitor.py` functions | Amber |
| `▶ ALERT SYSTEM` | `alert_system.py` functions | Red |
| `⚡ FULL PIPELINE` | All four modules in sequence | Green |

**Configurable fields** (editable before each scan):

| Field | Default | Description |
|-------|---------|-------------|
| TARGET IP | `192.168.56.102` | Machine to scan |
| PORTS | `1-1000` | Port range for nmap |
| LOG FILE | `/var/log/auth.log` | Auth log to parse |

**Colour coding:**

| Colour | Meaning |
|--------|---------|
| 🔴 Red | CRITICAL — reverse shell, backdoor, root login |
| 🟠 Amber | HIGH — brute force, outdated service, C2 port |
| 🔵 Teal | MEDIUM — suspicious name, exposed service |
| 🟢 Green | SUCCESS — clean result, file saved |
| Grey | INFO / DIM — metadata, separators |

All CSV and report files are still saved to disk exactly as the CLI versions do.

---

## Output Files

> All output files are gitignored — generated locally each scan, never committed.

| File | Generated by | Description |
|------|-------------|-------------|
| `scan_results.csv` | network_scanner | All ports per host |
| `incident_report.txt` | network_scanner | Network scan report |
| `process_scan_results.csv` | process_monitor | All process findings |
| `process_incident_report.txt` | process_monitor | Process report |
| `log_events.csv` | log_monitor | Parsed auth.log events |
| `log_incident_report.txt` | log_monitor | Log analysis report |
| `alert_log.json` | alert_system | Full alert audit trail |
| `alert_log.csv` | alert_system | Alert trail (flat CSV) |
| `soc_findings.csv` | soc_automation | Unified pipeline findings |
| `soc_full_report.txt` | soc_automation | Full SOC incident report |

---

## Live Scan Results — Metasploitable2

| Port | Service | Risk |
|------|---------|------|
| 21 | vsftpd 2.3.4 | CRITICAL — backdoor CVE-2011-2523, root shell on :6200 |
| 22 | OpenSSH 4.7p1 | HIGH — outdated, brute-force target |
| 23 | Telnet | HIGH — cleartext, credentials visible in Wireshark |
| 25 | Postfix SMTP | MEDIUM |
| 53 | ISC BIND 9.4.2 | MEDIUM — outdated DNS server |
| 80 | Apache 2.2.8 | HIGH — hosts DVWA, SQLi, XSS, file inclusion |
| 139/445 | Samba 3.x | CRITICAL — usermap_script exploit CVE-2007-2447 |
| 512-514 | rexec/rlogin/rsh | CRITICAL — no encryption, trivially exploitable |

---

## Why Python Over Bash/PowerShell?

| Feature | Bash | PowerShell | Python |
|---------|------|-----------|--------|
| Cross-platform | Linux only | Windows-focused | All platforms |
| Library ecosystem | Limited | Moderate | Vast (nmap, psutil, requests) |
| Data structures | Weak | Moderate | Full (dicts, classes) |
| Error handling | Basic | Moderate | Full try/except |
| SIEM integration | Hard | Moderate | Easy (REST APIs, JSON) |
| Regex / parsing | External tools | Built-in | Built-in + powerful |
| GUI / dashboard | Not possible | Limited | Full tkinter GUI |
| Reporting | Manual | Moderate | Full automation |

---

## Author

Lab completed as part of Python Automation for Security Operations coursework.
