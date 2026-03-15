import psutil
import csv
import datetime
import socket
import smtplib
import os
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from colorama import Fore, Style, init

init(autoreset=True)

# ─────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────
OUTPUT_CSV   = "process_scan_results.csv"
REPORT_FILE  = "process_incident_report.txt"

# Known malicious / suspicious process names
SUSPICIOUS_NAMES = [
    "nc", "netcat", "ncat",
    "meterpreter", "metasploit", "msfconsole",
    "mimikatz", "powersploit",
    "python", "python3",   # flag for review — may be legitimate
    "bash", "sh",          # flag if launched unexpectedly
    "socat", "cryptcat",
]

# Ports used by reverse shells / C2 frameworks
REVERSE_SHELL_PORTS = {4444, 4445, 1234, 31337, 8888, 9999, 6666, 5555}

# Ports targeted by brute-force tools
BRUTE_FORCE_PORTS = {21, 22, 23, 3306, 3389, 5900}

# Processes that smash high CPU may indicate crypto mining
CPU_THRESHOLD = 80.0   # percent

# Email config
EMAIL_ENABLED = False
SMTP_SERVER   = "smtp.gmail.com"
SMTP_PORT     = 587
EMAIL_FROM    = "your@email.com"
EMAIL_TO      = "soc@example.com"
EMAIL_PASS    = "your_app_password"


# ─────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────
def safe_get(proc, attr):
    """Safely read a psutil process attribute without crashing."""
    try:
        return getattr(proc, attr)()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return None


def get_connections(proc):
    """Return list of network connections for a process."""
    try:
        return proc.net_connections()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return []


# ─────────────────────────────────────────────
# CORE SCANNER  (fixed & extended from lab)
# ─────────────────────────────────────────────
def scan_processes():
    """
    Iterate all running processes and collect:
      - Basic info (pid, name, user, cpu%, memory%)
      - Network connections
      - Threat flags
    Returns a list of process dicts.
    """
    print(Fore.CYAN + "\n[+] Scanning all running processes ...\n")
    findings = []

    for proc in psutil.process_iter():
        pid  = proc.pid
        name = safe_get(proc, "name") or ""
        user = safe_get(proc, "username") or "unknown"
        cpu  = safe_get(proc, "cpu_percent") or 0.0
        mem  = safe_get(proc, "memory_percent") or 0.0
        conns = get_connections(proc)

        name_lower = name.lower()

        flags  = []
        alerts = []

        # ── Flag 1: suspicious name ──────────────────
        for bad in SUSPICIOUS_NAMES:
            if bad == name_lower or name_lower.startswith(bad):
                flags.append("suspicious_name")
                alerts.append(f"Suspicious process name: '{name}'")
                break

        # ── Flag 2: reverse shell port ───────────────
        for conn in conns:
            lport = conn.laddr.port if conn.laddr else None
            rport = conn.raddr.port if conn.raddr else None
            if lport in REVERSE_SHELL_PORTS or rport in REVERSE_SHELL_PORTS:
                flags.append("reverse_shell_port")
                alerts.append(
                    f"Connected on known C2 port "
                    f"(local:{lport} → remote:{rport})"
                )

        # ── Flag 3: brute-force activity ─────────────
        for conn in conns:
            rport = conn.raddr.port if conn.raddr else None
            if rport in BRUTE_FORCE_PORTS:
                flags.append("brute_force_target")
                alerts.append(
                    f"Outbound connection to brute-force port {rport}"
                )

        # ── Flag 4: high CPU (possible miner) ────────
        if cpu >= CPU_THRESHOLD:
            flags.append("high_cpu")
            alerts.append(f"Abnormally high CPU usage: {cpu:.1f}%")

        entry = {
            "timestamp": datetime.datetime.now().isoformat(),
            "pid":       pid,
            "name":      name,
            "user":      user,
            "cpu_pct":   round(cpu, 2),
            "mem_pct":   round(mem, 2),
            "flags":     flags,
            "alerts":    alerts,
            "connections": len(conns),
        }
        findings.append(entry)

    return findings


def print_findings(findings):
    """Print a clean summary — flagged processes first."""
    flagged   = [f for f in findings if f["flags"]]
    clean     = [f for f in findings if not f["flags"]]

    print(Fore.CYAN + Style.BRIGHT + f"  Total processes scanned : {len(findings)}")
    print(Fore.RED  + Style.BRIGHT + f"  Flagged processes       : {len(flagged)}")
    print(Fore.GREEN + Style.BRIGHT + f"  Clean processes         : {len(clean)}\n")

    if flagged:
        print(Fore.RED + "  ── FLAGGED PROCESSES ──────────────────────────────")
        for f in flagged:
            print(Fore.YELLOW + f"\n  PID {f['pid']:>6}  {f['name']:<20}  user={f['user']}")
            print(f"           CPU: {f['cpu_pct']}%   MEM: {f['mem_pct']}%   "
                  f"Connections: {f['connections']}")
            for alert in f["alerts"]:
                print(Fore.RED + f"           [!] {alert}")
    else:
        print(Fore.GREEN + "  No suspicious processes detected.")


# ─────────────────────────────────────────────
# CHALLENGE 1 — Export to CSV
# ─────────────────────────────────────────────
def export_csv(findings, filename):
    """Export all process findings to CSV."""
    if not findings:
        print(Fore.YELLOW + "[!] Nothing to export.")
        return

    rows = []
    for f in findings:
        rows.append({
            "timestamp":   f["timestamp"],
            "pid":         f["pid"],
            "name":        f["name"],
            "user":        f["user"],
            "cpu_pct":     f["cpu_pct"],
            "mem_pct":     f["mem_pct"],
            "connections": f["connections"],
            "flags":       "|".join(f["flags"]) if f["flags"] else "clean",
            "alerts":      " | ".join(f["alerts"]) if f["alerts"] else "",
        })

    with open(filename, "w", newline="") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    flagged_count = sum(1 for r in rows if r["flags"] != "clean")
    print(Fore.GREEN + f"\n[+] CSV exported → {filename}")
    print(f"    {len(rows)} processes total, {flagged_count} flagged")


# ─────────────────────────────────────────────
# CHALLENGE 2 — Email alerts
# ─────────────────────────────────────────────
def send_email_alert(subject, body):
    """Send alert email (set EMAIL_ENABLED = True and fill credentials)."""
    if not EMAIL_ENABLED:
        print(Fore.YELLOW + f"[EMAIL] (disabled) Subject: {subject}")
        return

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

        print(Fore.GREEN + f"[+] Alert email sent to {EMAIL_TO}")
    except Exception as e:
        print(Fore.RED + f"[!] Email failed: {e}")


# ─────────────────────────────────────────────
# CHALLENGE 3 — Detect brute force
# ─────────────────────────────────────────────
def detect_brute_force(findings):
    """Return processes making connections to common brute-force ports."""
    hits = [f for f in findings if "brute_force_target" in f["flags"]]
    if hits:
        print(Fore.YELLOW + "\n[*] Brute-force activity detected:")
        for h in hits:
            print(Fore.YELLOW + f"    PID {h['pid']} — {h['name']} ({h['user']})")
    return hits


# ─────────────────────────────────────────────
# CHALLENGE 4 — Detect reverse shells
# ─────────────────────────────────────────────
def detect_reverse_shells(findings):
    """Return processes connected on known reverse-shell ports."""
    hits = [f for f in findings if "reverse_shell_port" in f["flags"]]
    if hits:
        print(Fore.RED + "\n[*] Possible reverse shell detected:")
        for h in hits:
            print(Fore.RED + f"    PID {h['pid']} — {h['name']} ({h['user']})")
            for alert in h["alerts"]:
                if "C2" in alert:
                    print(Fore.RED + f"      → {alert}")
    return hits


# ─────────────────────────────────────────────
# CHALLENGE 5 — Incident report
# ─────────────────────────────────────────────
def generate_incident_report(findings, filename):
    """Write a structured incident report."""
    now      = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    hostname = socket.gethostname()
    flagged  = [f for f in findings if f["flags"]]

    lines = [
        "=" * 60,
        "    PROCESS MONITOR — INCIDENT REPORT",
        "=" * 60,
        f"Generated : {now}",
        f"Host      : {hostname}",
        f"Processes scanned : {len(findings)}",
        f"Flagged           : {len(flagged)}",
        "",
    ]

    if flagged:
        lines += ["─" * 60, "FLAGGED PROCESSES", "─" * 60]
        for f in flagged:
            lines.append(
                f"\nPID {f['pid']}  |  {f['name']}  |  user: {f['user']}"
            )
            lines.append(
                f"  CPU: {f['cpu_pct']}%  |  MEM: {f['mem_pct']}%  |  "
                f"Connections: {f['connections']}"
            )
            lines.append(f"  Flags: {', '.join(f['flags'])}")
            for alert in f["alerts"]:
                lines.append(f"  [!] {alert}")
    else:
        lines += ["─" * 60, "No suspicious processes found.", "─" * 60]

    # Severity
    rs   = any("reverse_shell_port"  in f["flags"] for f in findings)
    bf   = any("brute_force_target"  in f["flags"] for f in findings)
    cpu  = any("high_cpu"            in f["flags"] for f in findings)
    sn   = any("suspicious_name"     in f["flags"] for f in findings)

    severity = "CRITICAL" if rs else "HIGH" if bf else "MEDIUM" if (cpu or sn) else "LOW"

    lines += [
        "",
        "─" * 60,
        "SEVERITY ASSESSMENT",
        "─" * 60,
        f"  Overall severity: {severity}",
        "",
        "RECOMMENDED ACTIONS:",
        "  1. Kill any confirmed malicious processes immediately.",
        "  2. Capture process memory before killing (for forensics).",
        "  3. Check /var/log/auth.log for related login events.",
        "  4. Isolate the host if a reverse shell is confirmed.",
        "  5. Review cron jobs and startup scripts for persistence.",
        "=" * 60,
    ]

    report_text = "\n".join(lines)
    with open(filename, "w") as f:
        f.write(report_text)

    print(Fore.GREEN + f"\n[+] Incident report saved → {filename}")
    return report_text


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print(Fore.CYAN + Style.BRIGHT + "\n╔══════════════════════════════════════╗")
    print(Fore.CYAN + Style.BRIGHT +   "║   Python Process Monitor — SOC Lab   ║")
    print(Fore.CYAN + Style.BRIGHT +   "╚══════════════════════════════════════╝")

    # 1. Scan all processes
    findings = scan_processes()
    print_findings(findings)

    # 2. Specific threat checks
    print(Fore.CYAN + "\n[*] Running threat checks ...")
    bf_hits = detect_brute_force(findings)
    rs_hits = detect_reverse_shells(findings)

    # 3. Export CSV
    print(Fore.CYAN + "\n[*] Exporting to CSV ...")
    export_csv(findings, OUTPUT_CSV)

    # 4. Email alert if anything found
    flagged = [f for f in findings if f["flags"]]
    if flagged:
        alert_lines = []
        for f in flagged:
            alert_lines.append(f"PID {f['pid']} — {f['name']}: {'; '.join(f['alerts'])}")
        send_email_alert(
            subject=f"[SOC ALERT] Suspicious processes on {socket.gethostname()}",
            body="\n".join(alert_lines)
        )
    else:
        print(Fore.GREEN + "\n[+] No threats — no email alert needed.")

    # 5. Generate report
    print(Fore.CYAN + "\n[*] Generating incident report ...")
    report = generate_incident_report(findings, REPORT_FILE)
    print("\n" + report)