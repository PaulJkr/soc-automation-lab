import json
import csv
import os
import socket
import smtplib
import datetime
import requests
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from colorama import Fore, Style, init

init(autoreset=True)

# ─────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────

# Webhook endpoint — replace with your Slack / Teams / custom URL
WEBHOOK_URL     = "https://example.com/alert"      # replace with real webhook
WEBHOOK_ENABLED = False    # set True when you have a real endpoint

# Email
EMAIL_ENABLED = False
SMTP_SERVER   = "smtp.gmail.com"
SMTP_PORT     = 587
EMAIL_FROM    = "your@email.com"
EMAIL_TO      = "soc@example.com"
EMAIL_PASS    = "your_app_password"

# Persistent alert log
ALERT_LOG_FILE = "alert_log.json"
ALERT_CSV_FILE = "alert_log.csv"
REPORT_FILE    = "alert_incident_report.txt"

# Severity levels (ascending)
SEVERITY_LEVELS = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

# Which severity levels trigger email / webhook
EMAIL_THRESHOLD   = "HIGH"       # HIGH and CRITICAL trigger email
WEBHOOK_THRESHOLD = "MEDIUM"     # MEDIUM and above trigger webhook


# ─────────────────────────────────────────────
# ALERT OBJECT
# ─────────────────────────────────────────────
def build_alert(event: str, severity: str, source: str,
                details: dict = None, raw: str = "") -> dict:
    """
    Construct a standardised alert dict.

    Args:
        event    : short event name  e.g. "reverse_shell_detected"
        severity : INFO / LOW / MEDIUM / HIGH / CRITICAL
        source   : which script raised this  e.g. "process_monitor"
        details  : optional extra fields  e.g. {"pid": 1234, "ip": "..."}
        raw      : original log line or scan output for context
    """
    return {
        "id":        f"{datetime.datetime.now().strftime('%Y%m%d%H%M%S%f')}",
        "timestamp": datetime.datetime.now().isoformat(),
        "host":      socket.gethostname(),
        "source":    source,
        "event":     event,
        "severity":  severity.upper(),
        "details":   details or {},
        "raw":       raw[:200],
    }


def severity_index(s: str) -> int:
    try:
        return SEVERITY_LEVELS.index(s.upper())
    except ValueError:
        return 0


def meets_threshold(severity: str, threshold: str) -> bool:
    return severity_index(severity) >= severity_index(threshold)


# ─────────────────────────────────────────────
# CHANNEL 1 — Webhook  (Slack / Teams / SIEM)
# ─────────────────────────────────────────────
def send_webhook(alert: dict):
    """
    POST alert as JSON to a webhook endpoint.
    Works with Slack incoming webhooks, Microsoft Teams connectors,
    or any generic HTTP listener (e.g. a SIEM or custom Flask app).
    """
    if not WEBHOOK_ENABLED:
        print(Fore.YELLOW + f"[WEBHOOK] (disabled)  {alert['severity']} — {alert['event']}")
        return False

    # Slack-compatible payload — also accepted by most generic webhooks
    payload = {
        "text": (
            f"*[{alert['severity']}]* {alert['event']}\n"
            f"Host: `{alert['host']}` | Source: `{alert['source']}`\n"
            f"Time: {alert['timestamp']}\n"
            f"Details: {json.dumps(alert['details'])}\n"
            f"```{alert['raw']}```"
        ),
        # Full structured payload for non-Slack consumers
        "alert": alert,
    }

    try:
        resp = requests.post(
            WEBHOOK_URL,
            json=payload,
            timeout=5,
            headers={"Content-Type": "application/json"},
        )
        if resp.status_code == 200:
            print(Fore.GREEN + f"[+] Webhook delivered  ({resp.status_code})")
            return True
        else:
            print(Fore.RED + f"[!] Webhook failed  ({resp.status_code}): {resp.text[:80]}")
            return False
    except requests.exceptions.RequestException as e:
        print(Fore.RED + f"[!] Webhook error: {e}")
        return False


# ─────────────────────────────────────────────
# CHANNEL 2 — Email (SMTP)
# ─────────────────────────────────────────────
def send_email(alert: dict):
    """Send a formatted alert email via SMTP."""

    severity_prefix = {
        "CRITICAL": "[🔴 CRITICAL]",
        "HIGH":     "[🟠 HIGH]",
        "MEDIUM":   "[🟡 MEDIUM]",
        "LOW":      "[🟢 LOW]",
        "INFO":     "[ℹ INFO]",
    }
    prefix = severity_prefix.get(alert["severity"], "[ALERT]")

    subject = f"{prefix} SOC Alert — {alert['event']} on {alert['host']}"

    body = f"""
SECURITY ALERT
==============
Severity  : {alert['severity']}
Event     : {alert['event']}
Host      : {alert['host']}
Source    : {alert['source']}
Timestamp : {alert['timestamp']}
Alert ID  : {alert['id']}

Details
-------
{json.dumps(alert['details'], indent=2)}

Raw context
-----------
{alert['raw']}

---
This alert was generated automatically by alert_system.py
"""

    if not EMAIL_ENABLED:
        print(Fore.YELLOW + f"[EMAIL] (disabled)  {subject}")
        return False

    try:
        msg = MIMEMultipart()
        msg["From"]    = EMAIL_FROM
        msg["To"]      = EMAIL_TO
        msg["Subject"] = subject
        msg.attach(MIMEText(body, "plain"))

        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(EMAIL_FROM, EMAIL_PASS)
            server.sendmail(EMAIL_FROM, EMAIL_TO, msg.as_string())

        print(Fore.GREEN + f"[+] Email sent → {EMAIL_TO}  ({alert['severity']})")
        return True
    except Exception as e:
        print(Fore.RED + f"[!] Email failed: {e}")
        return False


# ─────────────────────────────────────────────
# CHANNEL 3 — Persistent log (JSON + CSV)
# ─────────────────────────────────────────────
def log_alert(alert: dict):
    """Append alert to both JSON log and CSV file."""
    # JSON log — full fidelity
    existing = []
    if os.path.exists(ALERT_LOG_FILE):
        try:
            with open(ALERT_LOG_FILE, "r") as f:
                existing = json.load(f)
        except json.JSONDecodeError:
            existing = []

    existing.append(alert)
    with open(ALERT_LOG_FILE, "w") as f:
        json.dump(existing, f, indent=2)

    # CSV log — flat row for spreadsheet / SIEM import
    write_header = not os.path.exists(ALERT_CSV_FILE)
    with open(ALERT_CSV_FILE, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "id", "timestamp", "host", "source",
            "event", "severity", "raw"
        ])
        if write_header:
            writer.writeheader()
        writer.writerow({
            "id":        alert["id"],
            "timestamp": alert["timestamp"],
            "host":      alert["host"],
            "source":    alert["source"],
            "event":     alert["event"],
            "severity":  alert["severity"],
            "raw":       alert["raw"][:120],
        })

    sev_colour = {
        "CRITICAL": Fore.RED,
        "HIGH":     Fore.YELLOW,
        "MEDIUM":   Fore.CYAN,
        "LOW":      Fore.GREEN,
        "INFO":     Fore.WHITE,
    }.get(alert["severity"], Fore.WHITE)

    print(sev_colour +
          f"  [LOGGED] {alert['severity']:<10} {alert['event']:<35} "
          f"src={alert['source']}")


# ─────────────────────────────────────────────
# MAIN DISPATCHER
# ─────────────────────────────────────────────
def dispatch(alert: dict):
    """
    Route an alert to every appropriate channel based on severity.
    Always logs to file. Email / webhook fire above their thresholds.
    """
    # Always log
    log_alert(alert)

    # Webhook for MEDIUM and above
    if meets_threshold(alert["severity"], WEBHOOK_THRESHOLD):
        send_webhook(alert)

    # Email for HIGH and CRITICAL
    if meets_threshold(alert["severity"], EMAIL_THRESHOLD):
        send_email(alert)


def dispatch_batch(alerts: list):
    """Dispatch a list of alerts and print a summary."""
    print(Fore.CYAN + f"\n[*] Dispatching {len(alerts)} alert(s) ...\n")
    for alert in alerts:
        dispatch(alert)

    counts = {}
    for a in alerts:
        counts[a["severity"]] = counts.get(a["severity"], 0) + 1

    print(Fore.CYAN + "\n[*] Dispatch summary:")
    for sev in reversed(SEVERITY_LEVELS):
        if sev in counts:
            print(f"    {sev:<10} {counts[sev]}")


# ─────────────────────────────────────────────
# CHALLENGE 3 — Brute force escalation
# ─────────────────────────────────────────────
def alert_brute_force(ip: str, attempts: int, source: str = "log_monitor") -> dict:
    """
    Build a brute-force alert.  Severity escalates with attempt count:
      5-9   → HIGH
      10+   → CRITICAL
    """
    severity = "CRITICAL" if attempts >= 10 else "HIGH"
    return build_alert(
        event    = "brute_force_attack",
        severity = severity,
        source   = source,
        details  = {"attacker_ip": ip, "failed_attempts": attempts},
        raw      = f"{attempts} failed SSH login attempts from {ip}",
    )


# ─────────────────────────────────────────────
# CHALLENGE 4 — Reverse shell escalation
# ─────────────────────────────────────────────
def alert_reverse_shell(pid: int = None, ip: str = None,
                         port: int = None, process: str = None,
                         source: str = "process_monitor") -> dict:
    """Always CRITICAL — a confirmed reverse shell is maximum severity."""
    details = {}
    if pid:     details["pid"]     = pid
    if ip:      details["c2_ip"]   = ip
    if port:    details["c2_port"] = port
    if process: details["process"] = process

    raw = (f"Reverse shell: process={process} pid={pid} "
           f"connecting to {ip}:{port}")

    return build_alert(
        event    = "reverse_shell_detected",
        severity = "CRITICAL",
        source   = source,
        details  = details,
        raw      = raw,
    )


# ─────────────────────────────────────────────
# CHALLENGE 5 — Incident report for a batch
# ─────────────────────────────────────────────
def generate_incident_report(alerts: list, filename: str) -> str:
    now      = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    hostname = socket.gethostname()

    criticals = [a for a in alerts if a["severity"] == "CRITICAL"]
    highs     = [a for a in alerts if a["severity"] == "HIGH"]

    overall = "CRITICAL" if criticals else "HIGH" if highs else "MEDIUM"

    lines = [
        "=" * 60,
        "      ALERT SYSTEM — INCIDENT REPORT",
        "=" * 60,
        f"Generated  : {now}",
        f"Host       : {hostname}",
        f"Total alerts in batch : {len(alerts)}",
        "",
        "─" * 60,
        "ALERT BREAKDOWN",
        "─" * 60,
    ]

    for sev in reversed(SEVERITY_LEVELS):
        batch = [a for a in alerts if a["severity"] == sev]
        if batch:
            lines.append(f"\n  [{sev}]")
            for a in batch:
                lines.append(f"    • {a['event']:<35}  src={a['source']}")
                if a["details"]:
                    lines.append(f"      {json.dumps(a['details'])}")

    lines += [
        "",
        "─" * 60,
        "SEVERITY ASSESSMENT",
        "─" * 60,
        f"  Overall severity: {overall}",
        "",
        "RECOMMENDED ACTIONS:",
        "  1. Immediately isolate host if reverse shell confirmed.",
        "  2. Block brute-force source IPs at the firewall.",
        "  3. Audit all user accounts for unauthorised changes.",
        "  4. Preserve disk image and memory for forensics.",
        "  5. Escalate to incident response team if CRITICAL.",
        "=" * 60,
    ]

    report_text = "\n".join(lines)
    with open(filename, "w") as f:
        f.write(report_text)

    print(Fore.GREEN + f"\n[+] Incident report saved → {filename}")
    return report_text


# ─────────────────────────────────────────────
# MAIN — demo with realistic alert batch
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print(Fore.CYAN + Style.BRIGHT + "\n╔══════════════════════════════════════╗")
    print(Fore.CYAN + Style.BRIGHT +   "║    Python Alert System — SOC Lab     ║")
    print(Fore.CYAN + Style.BRIGHT +   "╚══════════════════════════════════════╝")

    # Simulate alerts coming in from all three previous scripts
    alerts = [

        # ── From network_scanner.py ─────────────────────────────
        build_alert(
            event    = "suspicious_port_open",
            severity = "HIGH",
            source   = "network_scanner",
            details  = {"host": "192.168.56.101", "port": 4444,
                        "service": "unknown"},
            raw      = "Port 4444 open on 192.168.56.101 — known C2 port",
        ),
        build_alert(
            event    = "brute_force_service_exposed",
            severity = "MEDIUM",
            source   = "network_scanner",
            details  = {"host": "192.168.56.101", "port": 22,
                        "service": "ssh"},
            raw      = "SSH port 22 open and reachable from network",
        ),

        # ── From process_monitor.py ─────────────────────────────
        alert_reverse_shell(
            pid=6666, ip="10.10.10.5", port=4444, process="nc",
            source="process_monitor"
        ),
        build_alert(
            event    = "suspicious_process",
            severity = "MEDIUM",
            source   = "process_monitor",
            details  = {"pid": 9999, "name": "python3",
                        "user": "nobody", "cpu_pct": 95.4},
            raw      = "python3 running as nobody with 95.4% CPU",
        ),

        # ── From log_monitor.py ─────────────────────────────────
        alert_brute_force(ip="203.0.113.45", attempts=8,
                          source="log_monitor"),
        alert_brute_force(ip="10.0.0.99", attempts=12,
                          source="log_monitor"),
        build_alert(
            event    = "successful_root_login",
            severity = "HIGH",
            source   = "log_monitor",
            details  = {"ip": "192.168.56.200", "method": "password"},
            raw      = "Accepted password for root from 192.168.56.200",
        ),
        build_alert(
            event    = "backdoor_user_created",
            severity = "CRITICAL",
            source   = "log_monitor",
            details  = {"username": "backdoor", "uid": 0},
            raw      = "new user: name=backdoor, UID=0, GID=0, shell=/bin/bash",
        ),
        build_alert(
            event    = "port_scan_detected",
            severity = "LOW",
            source   = "network_scanner",
            details  = {"scanner_ip": "192.168.56.1"},
            raw      = "Rapid sequential port access from 192.168.56.1",
        ),
    ]

    # Dispatch everything
    dispatch_batch(alerts)

    # Generate the incident report
    print(Fore.CYAN + "\n[*] Generating incident report ...")
    report = generate_incident_report(alerts, REPORT_FILE)
    print("\n" + report)