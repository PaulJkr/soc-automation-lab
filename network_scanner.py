import nmap
import csv
import smtplib
import datetime
import socket
import os
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from colorama import Fore, Style, init

init(autoreset=True)

# ─────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────
TARGET        = "192.168.56.102"      # Change to your target IP (e.g. 192.168.56.101)
PORT_RANGE    = "1-1000"
OUTPUT_CSV    = "scan_results.csv"
REPORT_FILE   = "incident_report.txt"

# Email config (fill in to enable alerts)
EMAIL_ENABLED = False
SMTP_SERVER   = "smtp.gmail.com"
SMTP_PORT     = 587
EMAIL_FROM    = "your@email.com"
EMAIL_TO      = "soc@example.com"
EMAIL_PASS    = "your_app_password"

# Ports that suggest reverse shells / C2 channels
SUSPICIOUS_PORTS = {4444, 4445, 1234, 31337, 8888, 9999, 6666}

# Common brute-forceable services
BRUTE_FORCE_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet",
                     3389: "RDP", 5900: "VNC", 3306: "MySQL"}


# ─────────────────────────────────────────────
# CORE SCANNER  (fixed & cleaned up from lab)
# ─────────────────────────────────────────────
def run_scan(target: str, ports: str) -> dict:
    """Run nmap scan and return structured results."""
    scanner = nmap.PortScanner()
    print(Fore.CYAN + f"\n[+] Scanning {target} on ports {ports} ...")

    try:
        scanner.scan(target, ports)
    except nmap.PortScannerError as e:
        print(Fore.RED + f"[!] Scan error: {e}")
        return {}

    results = {}
    for host in scanner.all_hosts():
        results[host] = {
            "state": scanner[host].state(),
            "protocols": {}
        }
        for protocol in scanner[host].all_protocols():
            results[host]["protocols"][protocol] = {}
            for port in sorted(scanner[host][protocol].keys()):
                info = scanner[host][protocol][port]
                results[host]["protocols"][protocol][port] = {
                    "state":   info["state"],
                    "name":    info.get("name", ""),
                    "product": info.get("product", ""),
                    "version": info.get("version", ""),
                }

    return results


def print_results(results: dict):
    """Pretty-print scan results."""
    if not results:
        print(Fore.YELLOW + "[!] No hosts found.")
        return

    for host, data in results.items():
        print(Fore.GREEN + f"\n  Host  : {host}")
        print(Fore.GREEN + f"  State : {data['state']}")
        for proto, ports in data["protocols"].items():
            print(Fore.CYAN + f"\n  Protocol: {proto}")
            print(f"  {'PORT':<10}{'STATE':<12}{'SERVICE':<16}{'VERSION'}")
            print(f"  {'-'*55}")
            for port, info in ports.items():
                color = Fore.RED if info["state"] == "open" else Fore.WHITE
                ver = f"{info['product']} {info['version']}".strip()
                print(color + f"  {port:<10}{info['state']:<12}{info['name']:<16}{ver}")


# ─────────────────────────────────────────────
# CHALLENGE 1 — Export to CSV
# ─────────────────────────────────────────────
def export_csv(results: dict, filename: str):
    """Write scan results to a CSV file."""
    rows = []
    for host, data in results.items():
        for proto, ports in data["protocols"].items():
            for port, info in ports.items():
                rows.append({
                    "timestamp": datetime.datetime.now().isoformat(),
                    "host":      host,
                    "host_state":data["state"],
                    "protocol":  proto,
                    "port":      port,
                    "state":     info["state"],
                    "service":   info["name"],
                    "product":   info["product"],
                    "version":   info["version"],
                })

    if not rows:
        print(Fore.YELLOW + "[!] No data to export.")
        return

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    print(Fore.GREEN + f"\n[+] Results exported → {filename}  ({len(rows)} rows)")


# ─────────────────────────────────────────────
# CHALLENGE 2 — Email alerts
# ─────────────────────────────────────────────
def send_email_alert(subject: str, body: str):
    """Send an email alert via SMTP (requires EMAIL_ENABLED = True)."""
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

        print(Fore.GREEN + f"[+] Email alert sent to {EMAIL_TO}")
    except Exception as e:
        print(Fore.RED + f"[!] Email failed: {e}")


# ─────────────────────────────────────────────
# CHALLENGE 3 — Detect brute-force targets
# ─────────────────────────────────────────────
def detect_brute_force_targets(results: dict) -> list:
    """Flag open ports that are commonly brute-forced."""
    findings = []
    for host, data in results.items():
        for proto, ports in data["protocols"].items():
            for port, info in ports.items():
                if info["state"] == "open" and port in BRUTE_FORCE_PORTS:
                    service = BRUTE_FORCE_PORTS[port]
                    msg = (f"[BRUTE-FORCE RISK] {host}:{port} "
                           f"{service} is open — common brute-force target")
                    print(Fore.YELLOW + "  " + msg)
                    findings.append({"host": host, "port": port,
                                     "service": service, "finding": msg})
    return findings


# ─────────────────────────────────────────────
# CHALLENGE 4 — Detect reverse shells
# ─────────────────────────────────────────────
def detect_reverse_shells(results: dict) -> list:
    """Flag ports associated with reverse shells / C2 frameworks."""
    findings = []
    for host, data in results.items():
        for proto, ports in data["protocols"].items():
            for port, info in ports.items():
                if info["state"] == "open" and port in SUSPICIOUS_PORTS:
                    msg = (f"[REVERSE SHELL RISK] {host}:{port} "
                           f"— known C2/reverse-shell port ({info['name'] or 'unknown service'})")
                    print(Fore.RED + "  " + msg)
                    findings.append({"host": host, "port": port,
                                     "service": info["name"], "finding": msg})
    return findings


# ─────────────────────────────────────────────
# CHALLENGE 5 — Automated incident report
# ─────────────────────────────────────────────
def generate_incident_report(results: dict, bf_findings: list,
                              rs_findings: list, filename: str):
    """Write a structured incident report to a text file."""
    now  = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    host = socket.gethostname()

    lines = [
        "=" * 60,
        "       AUTOMATED SECURITY SCAN INCIDENT REPORT",
        "=" * 60,
        f"Generated  : {now}",
        f"Analyst    : {host} (automated)",
        f"Target     : {TARGET}",
        f"Port range : {PORT_RANGE}",
        "",
        "─" * 60,
        "OPEN PORTS",
        "─" * 60,
    ]

    for h, data in results.items():
        lines.append(f"\nHost: {h}  [{data['state']}]")
        for proto, ports in data["protocols"].items():
            for port, info in ports.items():
                if info["state"] == "open":
                    ver = f"{info['product']} {info['version']}".strip()
                    lines.append(f"  {port}/{proto:<5} {info['name']:<14} {ver}")

    lines += ["", "─" * 60, "BRUTE-FORCE RISK", "─" * 60]
    if bf_findings:
        for f in bf_findings:
            lines.append(f"  {f['finding']}")
    else:
        lines.append("  None detected.")

    lines += ["", "─" * 60, "REVERSE SHELL / C2 RISK", "─" * 60]
    if rs_findings:
        for f in rs_findings:
            lines.append(f"  {f['finding']}")
    else:
        lines.append("  None detected.")

    severity = "HIGH" if (bf_findings or rs_findings) else "LOW"
    lines += [
        "",
        "─" * 60,
        "SEVERITY ASSESSMENT",
        "─" * 60,
        f"  Overall severity: {severity}",
        "",
        "RECOMMENDED ACTIONS:",
        "  1. Verify all open ports are intentional.",
        "  2. Close or firewall any unexpected open ports.",
        "  3. Enable fail2ban or equivalent for brute-force targets.",
        "  4. Investigate any C2/reverse-shell ports immediately.",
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
    print(Fore.CYAN + Style.BRIGHT +   "║   Python Network Scanner — SOC Lab   ║")
    print(Fore.CYAN + Style.BRIGHT +   "╚══════════════════════════════════════╝")

    # 1. Run scan
    results = run_scan(TARGET, PORT_RANGE)
    print_results(results)

    # 2. Export CSV
    print(Fore.CYAN + "\n[*] Exporting results to CSV ...")
    export_csv(results, OUTPUT_CSV)

    # 3. Threat detection
    print(Fore.CYAN + "\n[*] Running threat detection ...")
    bf_findings = detect_brute_force_targets(results)
    rs_findings = detect_reverse_shells(results)

    if not bf_findings and not rs_findings:
        print(Fore.GREEN + "  No immediate threats detected.")

    # 4. Email alert if threats found
    if bf_findings or rs_findings:
        all_findings = bf_findings + rs_findings
        body = "\n".join(f["finding"] for f in all_findings)
        send_email_alert(
            subject=f"[SOC ALERT] Threats detected on {TARGET}",
            body=f"Scan of {TARGET} flagged the following:\n\n{body}"
        )

    # 5. Generate report
    print(Fore.CYAN + "\n[*] Generating incident report ...")
    report = generate_incident_report(results, bf_findings, rs_findings, REPORT_FILE)
    print("\n" + report)