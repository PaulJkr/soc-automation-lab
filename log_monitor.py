import re
import os
import csv
import time
import socket
import smtplib
import datetime
import collections
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from colorama import Fore, Style, init

init(autoreset=True)

# ─────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────
LOG_FILE          = "/var/log/auth.log"          # Change to your log path
OUTPUT_CSV        = "log_events.csv"
REPORT_FILE       = "log_incident_report.txt"
TAIL_MODE         = False   # Set True to monitor live (like `tail -f`)
TAIL_INTERVAL     = 1.0     # seconds between live checks

# Brute force: how many failures from one IP = alert
BRUTE_FORCE_THRESHOLD = 5

# Email config
EMAIL_ENABLED = False
SMTP_SERVER   = "smtp.gmail.com"
SMTP_PORT     = 587
EMAIL_FROM    = "your@email.com"
EMAIL_TO      = "soc@example.com"
EMAIL_PASS    = "your_app_password"

# ─────────────────────────────────────────────
# REGEX PATTERNS  (covers Ubuntu/Debian auth.log format)
# ─────────────────────────────────────────────
PATTERNS = {
    # Failed SSH password attempt — extract user and IP
    "failed_login": re.compile(
        r"Failed password for(?: invalid user)? (\S+) from ([\d\.]+)"
    ),
    # Successful SSH login
    "successful_login": re.compile(
        r"Accepted (?:password|publickey) for (\S+) from ([\d\.]+)"
    ),
    # Root login attempt
    "root_login": re.compile(
        r"(?:Failed|Accepted) (?:password|publickey) for root from ([\d\.]+)"
    ),
    # New user created
    "new_user": re.compile(
        r"new user: name=(\S+)"
    ),
    # Sudo privilege escalation
    "sudo_use": re.compile(
        r"sudo:.*?(\S+) : TTY=\S+ ; PWD=\S+ ; USER=(\S+) ; COMMAND=(.+)"
    ),
    # Possible reverse shell in command log (bash -i, /dev/tcp, nc -e)
    "reverse_shell_cmd": re.compile(
        r"(bash\s+-i|/dev/tcp/|nc\s+-e|ncat\s+-e|python.*socket|socat.*exec)"
    ),
    # Invalid / non-existent user
    "invalid_user": re.compile(
        r"Invalid user (\S+) from ([\d\.]+)"
    ),
}

# ─────────────────────────────────────────────
# EVENT PARSER
# ─────────────────────────────────────────────
def parse_line(line: str) -> dict | None:
    """
    Match a log line against all patterns.
    Returns an event dict or None if no pattern matches.
    """
    line = line.strip()
    if not line:
        return None

    for event_type, pattern in PATTERNS.items():
        match = pattern.search(line)
        if match:
            return {
                "timestamp": datetime.datetime.now().isoformat(),
                "event":     event_type,
                "raw":       line,
                "groups":    match.groups(),
            }
    return None


def extract_ip(event: dict) -> str | None:
    """Pull the IP address out of an event's regex groups."""
    groups = event.get("groups", ())
    for g in groups:
        if g and re.match(r"^\d+\.\d+\.\d+\.\d+$", g):
            return g
    return None


def extract_user(event: dict) -> str:
    """Pull the username out of an event's regex groups (first non-IP group)."""
    groups = event.get("groups", ())
    for g in groups:
        if g and not re.match(r"^\d+\.\d+\.\d+\.\d+$", g):
            return g
    return "unknown"


# ─────────────────────────────────────────────
# CORE MONITOR
# ─────────────────────────────────────────────
def monitor_log(logfile: str, tail: bool = False) -> list:
    """
    Read logfile and parse every line into events.
    If tail=True, keeps watching for new lines until Ctrl-C.
    """
    events = []

    if not os.path.exists(logfile):
        print(Fore.RED + f"[!] Log file not found: {logfile}")
        print(Fore.YELLOW + "    On Kali: sudo chmod 644 /var/log/auth.log")
        return events

    print(Fore.CYAN + f"\n[+] Reading log: {logfile}")

    with open(logfile, "r", errors="replace") as f:
        lines = f.readlines()

    print(Fore.CYAN + f"    {len(lines)} lines to analyse\n")

    for line in lines:
        event = parse_line(line)
        if event:
            events.append(event)
            _print_event(event)

    if tail:
        print(Fore.CYAN + "\n[*] Entering live tail mode (Ctrl-C to stop) ...")
        try:
            with open(logfile, "r", errors="replace") as f:
                f.seek(0, 2)                  # jump to end of file
                while True:
                    line = f.readline()
                    if line:
                        event = parse_line(line)
                        if event:
                            events.append(event)
                            _print_event(event)
                    else:
                        time.sleep(TAIL_INTERVAL)
        except KeyboardInterrupt:
            print(Fore.CYAN + "\n[*] Live monitoring stopped.")

    return events


def _print_event(event: dict):
    """Colour-coded console output per event type."""
    colour_map = {
        "failed_login":      Fore.YELLOW,
        "successful_login":  Fore.GREEN,
        "root_login":        Fore.RED,
        "new_user":          Fore.MAGENTA,
        "sudo_use":          Fore.CYAN,
        "reverse_shell_cmd": Fore.RED,
        "invalid_user":      Fore.YELLOW,
    }
    colour = colour_map.get(event["event"], Fore.WHITE)
    ip   = extract_ip(event)   or ""
    user = extract_user(event) or ""
    print(colour + f"  [{event['event'].upper():<22}]  user={user:<16} ip={ip}")


# ─────────────────────────────────────────────
# CHALLENGE 1 — Export to CSV
# ─────────────────────────────────────────────
def export_csv(events: list, filename: str):
    """Write all parsed events to CSV."""
    if not events:
        print(Fore.YELLOW + "[!] No events to export.")
        return

    rows = []
    for e in events:
        rows.append({
            "timestamp": e["timestamp"],
            "event":     e["event"],
            "user":      extract_user(e),
            "ip":        extract_ip(e) or "",
            "raw":       e["raw"][:120],          # truncate very long lines
        })

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    print(Fore.GREEN + f"\n[+] CSV exported → {filename}  ({len(rows)} events)")


# ─────────────────────────────────────────────
# CHALLENGE 2 — Email alerts
# ─────────────────────────────────────────────
def send_email_alert(subject: str, body: str):
    if not EMAIL_ENABLED:
        print(Fore.YELLOW + f"[EMAIL] (disabled)  Subject: {subject}")
        return
    try:
        msg = MIMEMultipart()
        msg["From"]    = EMAIL_FROM
        msg["To"]      = EMAIL_TO
        msg["Subject"] = subject
        msg.attach(MIMEText(body, "plain"))
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as s:
            s.starttls()
            s.login(EMAIL_FROM, EMAIL_PASS)
            s.sendmail(EMAIL_FROM, EMAIL_TO, msg.as_string())
        print(Fore.GREEN + f"[+] Alert sent to {EMAIL_TO}")
    except Exception as e:
        print(Fore.RED + f"[!] Email failed: {e}")


# ─────────────────────────────────────────────
# CHALLENGE 3 — Brute force detection
# ─────────────────────────────────────────────
def detect_brute_force(events: list) -> dict:
    """
    Count failed logins per source IP.
    Any IP that exceeds BRUTE_FORCE_THRESHOLD is flagged.
    Returns dict: {ip: count} for offending IPs.
    """
    fail_counts = collections.Counter()

    for e in events:
        if e["event"] in ("failed_login", "invalid_user"):
            ip = extract_ip(e)
            if ip:
                fail_counts[ip] += 1

    attackers = {ip: count for ip, count in fail_counts.items()
                 if count >= BRUTE_FORCE_THRESHOLD}

    if attackers:
        print(Fore.RED + "\n[!] BRUTE FORCE DETECTED:")
        for ip, count in sorted(attackers.items(), key=lambda x: -x[1]):
            print(Fore.RED + f"    {ip}  →  {count} failed attempts")
        send_email_alert(
            subject="[SOC ALERT] Brute force attack detected",
            body="\n".join(f"{ip}: {c} attempts" for ip, c in attackers.items())
        )
    else:
        print(Fore.GREEN + "\n[+] No brute force activity detected.")

    return attackers


# ─────────────────────────────────────────────
# CHALLENGE 4 — Reverse shell detection
# ─────────────────────────────────────────────
def detect_reverse_shells(events: list) -> list:
    """Flag log lines containing reverse shell command signatures."""
    hits = [e for e in events if e["event"] == "reverse_shell_cmd"]

    if hits:
        print(Fore.RED + "\n[!] REVERSE SHELL INDICATORS IN LOGS:")
        for h in hits:
            print(Fore.RED + f"    {h['raw'][:100]}")
        send_email_alert(
            subject="[SOC CRITICAL] Reverse shell command detected in logs",
            body="\n".join(h["raw"] for h in hits)
        )
    else:
        print(Fore.GREEN + "\n[+] No reverse shell indicators in logs.")

    return hits


# ─────────────────────────────────────────────
# CHALLENGE 5 — Incident report
# ─────────────────────────────────────────────
def generate_incident_report(events: list, attackers: dict,
                              rs_hits: list, filename: str) -> str:
    now      = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    hostname = socket.gethostname()

    # Event counts
    counts = collections.Counter(e["event"] for e in events)

    lines = [
        "=" * 60,
        "      LOG MONITOR — INCIDENT REPORT",
        "=" * 60,
        f"Generated  : {now}",
        f"Host       : {hostname}",
        f"Log file   : {LOG_FILE}",
        f"Total events parsed: {len(events)}",
        "",
        "─" * 60,
        "EVENT SUMMARY",
        "─" * 60,
    ]
    for event_type, count in sorted(counts.items()):
        lines.append(f"  {event_type:<25} {count:>4}")

    lines += ["", "─" * 60, "BRUTE FORCE SOURCES", "─" * 60]
    if attackers:
        for ip, count in sorted(attackers.items(), key=lambda x: -x[1]):
            lines.append(f"  {ip:<18} {count} failed attempts")
    else:
        lines.append("  None detected.")

    lines += ["", "─" * 60, "REVERSE SHELL INDICATORS", "─" * 60]
    if rs_hits:
        for h in rs_hits:
            lines.append(f"  {h['raw'][:80]}")
    else:
        lines.append("  None detected.")

    # Root login attempts
    root_events = [e for e in events if e["event"] == "root_login"]
    lines += ["", "─" * 60, "ROOT LOGIN ATTEMPTS", "─" * 60]
    if root_events:
        for e in root_events:
            lines.append(f"  {extract_ip(e)}  →  {e['raw'][:60]}")
    else:
        lines.append("  None detected.")

    severity = (
        "CRITICAL" if rs_hits else
        "HIGH"     if attackers or root_events else
        "MEDIUM"   if counts.get("failed_login", 0) > 0 else
        "LOW"
    )

    lines += [
        "",
        "─" * 60,
        "SEVERITY ASSESSMENT",
        "─" * 60,
        f"  Overall severity: {severity}",
        "",
        "RECOMMENDED ACTIONS:",
        "  1. Block attacking IPs via iptables / fail2ban.",
        "  2. Investigate any successful logins from flagged IPs.",
        "  3. Review new user accounts for unauthorised creation.",
        "  4. Investigate any reverse shell command executions.",
        "  5. Force password resets for affected accounts.",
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
    print(Fore.CYAN + Style.BRIGHT +   "║    Python Log Monitor — SOC Lab      ║")
    print(Fore.CYAN + Style.BRIGHT +   "╚══════════════════════════════════════╝")

    # 1. Parse the log
    events = monitor_log(LOG_FILE, tail=TAIL_MODE)

    if not events:
        print(Fore.YELLOW + "\n[!] No matching events found in log.")
        print(Fore.YELLOW +   "    Try running with simulated data (see bottom of file).")
    else:
        print(Fore.CYAN + f"\n[*] Parsed {len(events)} security events total.")

    # 2. Threat detection
    print(Fore.CYAN + "\n[*] Running brute force detection ...")
    attackers = detect_brute_force(events)

    print(Fore.CYAN + "\n[*] Running reverse shell detection ...")
    rs_hits = detect_reverse_shells(events)

    # 3. Export CSV
    print(Fore.CYAN + "\n[*] Exporting events to CSV ...")
    export_csv(events, OUTPUT_CSV)

    # 4. Generate report
    print(Fore.CYAN + "\n[*] Generating incident report ...")
    report = generate_incident_report(events, attackers, rs_hits, REPORT_FILE)
    print("\n" + report)