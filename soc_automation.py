import argparse
import datetime
import socket
import os
import csv
import json
import sys
from colorama import Fore, Style, init
sys.path.insert(0, os.path.dirname(__file__))

import nmap as nmap_lib
import psutil
from network_scanner  import run_scan, detect_brute_force_targets, detect_reverse_shells as net_rs
from process_monitor  import scan_processes, detect_brute_force as proc_bf, detect_reverse_shells as proc_rs
from log_monitor      import monitor_log, detect_brute_force as log_bf, detect_reverse_shells as log_rs
from alert_system     import (build_alert, alert_brute_force, alert_reverse_shell,
                               dispatch_batch, generate_incident_report,
                               ALERT_CSV_FILE, REPORT_FILE)

init(autoreset=True)

# ─────────────────────────────────────────────
# CONFIGURATION  (override via CLI args)
# ─────────────────────────────────────────────
DEFAULT_TARGET    = "127.0.0.1"          # change to 192.168.56.101 on Kali
DEFAULT_PORTS     = "1-1000"
DEFAULT_LOG_FILE  = "/var/log/auth.log"
SOC_REPORT_FILE   = "soc_full_report.txt"
SOC_CSV_FILE      = "soc_findings.csv"


# ─────────────────────────────────────────────
# BANNER
# ─────────────────────────────────────────────
def print_banner():
    print(Fore.CYAN + Style.BRIGHT + """
╔══════════════════════════════════════════════════╗
║        Python SOC Automation Tool v1.0           ║
║   Network • Processes • Logs • Alerts • Report   ║
╚══════════════════════════════════════════════════╝""")


# ─────────────────────────────────────────────
# PHASE 1 — NETWORK SCAN
# ─────────────────────────────────────────────
def phase_network(target: str, ports: str) -> list:
    """Run nmap scan and convert findings to alert objects."""
    print(Fore.CYAN + Style.BRIGHT + "\n━━━  PHASE 1: NETWORK SCAN  ━━━")
    alerts = []

    try:
        results = run_scan(target, ports)
    except Exception as e:
        print(Fore.RED + f"[!] Network scan failed: {e}")
        return alerts

    if not results:
        print(Fore.YELLOW + "[!] No hosts responded.")
        return alerts

    # Brute-force exposed services
    for finding in detect_brute_force_targets(results):
        alerts.append(build_alert(
            event    = "brute_force_service_exposed",
            severity = "MEDIUM",
            source   = "network_scanner",
            details  = {"host": finding["host"], "port": finding["port"],
                        "service": finding["service"]},
            raw      = finding["finding"],
        ))

    # Reverse-shell / C2 ports open
    for finding in net_rs(results):
        alerts.append(build_alert(
            event    = "c2_port_open",
            severity = "HIGH",
            source   = "network_scanner",
            details  = {"host": finding["host"], "port": finding["port"]},
            raw      = finding["finding"],
        ))

    print(Fore.GREEN + f"[+] Network phase complete — {len(alerts)} alert(s) raised.")
    return alerts


# ─────────────────────────────────────────────
# PHASE 2 — PROCESS MONITOR
# ─────────────────────────────────────────────
def phase_processes() -> list:
    """Scan running processes and convert findings to alert objects."""
    print(Fore.CYAN + Style.BRIGHT + "\n━━━  PHASE 2: PROCESS MONITOR  ━━━")
    alerts = []

    try:
        findings = scan_processes()
    except Exception as e:
        print(Fore.RED + f"[!] Process scan failed: {e}")
        return alerts

    # Reverse shells
    for hit in proc_rs(findings):
        conns = hit.get("connections", 0)
        alerts.append(alert_reverse_shell(
            pid     = hit["pid"],
            process = hit["name"],
            source  = "process_monitor",
        ))

    # Brute-force outbound connections
    for hit in proc_bf(findings):
        alerts.append(build_alert(
            event    = "brute_force_process",
            severity = "HIGH",
            source   = "process_monitor",
            details  = {"pid": hit["pid"], "name": hit["name"],
                        "user": hit["user"]},
            raw      = f"Process {hit['name']} (pid {hit['pid']}) making brute-force connections",
        ))

    # High CPU / suspicious name (not already caught above)
    for proc in findings:
        if proc["flags"] and "reverse_shell_port" not in proc["flags"] \
                         and "brute_force_target" not in proc["flags"]:
            severity = "HIGH" if "high_cpu" in proc["flags"] else "MEDIUM"
            alerts.append(build_alert(
                event    = "suspicious_process",
                severity = severity,
                source   = "process_monitor",
                details  = {"pid": proc["pid"], "name": proc["name"],
                            "user": proc["user"], "cpu": proc["cpu_pct"],
                            "flags": proc["flags"]},
                raw      = f"pid={proc['pid']} {proc['name']} flags={proc['flags']}",
            ))

    print(Fore.GREEN + f"[+] Process phase complete — {len(alerts)} alert(s) raised.")
    return alerts


# ─────────────────────────────────────────────
# PHASE 3 — LOG MONITOR
# ─────────────────────────────────────────────
def phase_logs(log_file: str) -> list:
    """Parse auth.log and convert findings to alert objects."""
    print(Fore.CYAN + Style.BRIGHT + "\n━━━  PHASE 3: LOG MONITOR  ━━━")
    alerts = []

    events = monitor_log(log_file, tail=False)

    if not events:
        print(Fore.YELLOW + "[!] No events parsed from log.")
        return alerts

    # Brute force
    attackers = log_bf(events)
    for ip, count in attackers.items():
        alerts.append(alert_brute_force(ip=ip, attempts=count,
                                        source="log_monitor"))

    # Reverse shell commands in logs
    for hit in log_rs(events):
        alerts.append(build_alert(
            event    = "reverse_shell_command_in_log",
            severity = "CRITICAL",
            source   = "log_monitor",
            details  = {"raw": hit["raw"][:100]},
            raw      = hit["raw"],
        ))

    # Root logins
    root_logins = [e for e in events if e["event"] == "root_login"]
    for e in root_logins:
        from log_monitor import extract_ip
        ip = extract_ip(e) or "unknown"
        alerts.append(build_alert(
            event    = "root_login_attempt",
            severity = "HIGH",
            source   = "log_monitor",
            details  = {"ip": ip},
            raw      = e["raw"],
        ))

    # New users created
    new_users = [e for e in events if e["event"] == "new_user"]
    for e in new_users:
        from log_monitor import extract_user
        alerts.append(build_alert(
            event    = "new_user_created",
            severity = "HIGH",
            source   = "log_monitor",
            details  = {"username": extract_user(e)},
            raw      = e["raw"],
        ))

    print(Fore.GREEN + f"[+] Log phase complete — {len(alerts)} alert(s) raised.")
    return alerts


# ─────────────────────────────────────────────
# PHASE 4 — UNIFIED CSV EXPORT
# ─────────────────────────────────────────────
def export_unified_csv(all_alerts: list, filename: str):
    """Write every alert from all phases into one CSV."""
    if not all_alerts:
        return

    rows = []
    for a in all_alerts:
        rows.append({
            "id":        a["id"],
            "timestamp": a["timestamp"],
            "phase":     a["source"],
            "event":     a["event"],
            "severity":  a["severity"],
            "host":      a["host"],
            "details":   json.dumps(a["details"]),
            "raw":       a["raw"][:120],
        })

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    print(Fore.GREEN + f"\n[+] Unified CSV exported → {filename}  ({len(rows)} alerts)")


# ─────────────────────────────────────────────
# PHASE 5 — UNIFIED INCIDENT REPORT
# ─────────────────────────────────────────────
def generate_soc_report(all_alerts: list, target: str,
                         log_file: str, filename: str) -> str:
    """Generate a full-pipeline incident report."""
    now      = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    hostname = socket.gethostname()

    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    counts = {s: sum(1 for a in all_alerts if a["severity"] == s)
              for s in severity_order}

    overall = next(
        (s for s in severity_order if counts[s] > 0), "LOW"
    )

    lines = [
        "=" * 65,
        "         FULL SOC AUTOMATION — INCIDENT REPORT",
        "=" * 65,
        f"Generated  : {now}",
        f"Analyst    : {hostname} (automated)",
        f"Scan target: {target}",
        f"Log file   : {log_file}",
        f"Total alerts: {len(all_alerts)}",
        "",
        "─" * 65,
        "ALERT COUNT BY SEVERITY",
        "─" * 65,
    ]
    for sev in severity_order:
        bar = "█" * counts[sev]
        lines.append(f"  {sev:<10} {counts[sev]:>3}  {bar}")

    lines += ["", "─" * 65, "FINDINGS BY PHASE", "─" * 65]

    for phase in ["network_scanner", "process_monitor", "log_monitor"]:
        phase_alerts = [a for a in all_alerts if a["source"] == phase]
        if not phase_alerts:
            continue
        lines.append(f"\n  [{phase.upper()}]")
        for a in sorted(phase_alerts,
                        key=lambda x: severity_order.index(x["severity"])):
            lines.append(
                f"    [{a['severity']:<8}] {a['event']}"
            )
            if a["details"]:
                lines.append(f"             {json.dumps(a['details'])}")

    lines += [
        "",
        "─" * 65,
        "SEVERITY ASSESSMENT",
        "─" * 65,
        f"  Overall severity: {overall}",
        "",
        "RECOMMENDED ACTIONS:",
        "  1. Isolate host immediately if reverse shell confirmed.",
        "  2. Block all brute-force source IPs at the perimeter.",
        "  3. Kill and forensically preserve any malicious processes.",
        "  4. Audit new user accounts — remove any unauthorised ones.",
        "  5. Rotate credentials for all accounts on affected hosts.",
        "  6. Preserve disk image and memory before remediation.",
        "  7. File a formal incident ticket and notify management.",
        "=" * 65,
    ]

    report_text = "\n".join(lines)
    with open(filename, "w") as f:
        f.write(report_text)

    print(Fore.GREEN + f"[+] SOC report saved → {filename}")
    return report_text


# ─────────────────────────────────────────────
# CLI ARGUMENT PARSER
# ─────────────────────────────────────────────
def parse_args():
    parser = argparse.ArgumentParser(
        description="Python SOC Automation Tool — full pipeline"
    )
    parser.add_argument("--target",    default=DEFAULT_TARGET,
                        help="IP to scan (default: 127.0.0.1)")
    parser.add_argument("--ports",     default=DEFAULT_PORTS,
                        help="Port range (default: 1-1000)")
    parser.add_argument("--log",       default=DEFAULT_LOG_FILE,
                        help="Auth log path (default: /var/log/auth.log)")
    parser.add_argument("--skip-scan", action="store_true",
                        help="Skip network scan phase")
    parser.add_argument("--skip-procs",action="store_true",
                        help="Skip process monitor phase")
    parser.add_argument("--skip-logs", action="store_true",
                        help="Skip log monitor phase")
    return parser.parse_args()


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
if __name__ == "__main__":
    args = parse_args()
    print_banner()

    print(Fore.CYAN + f"""
  Target  : {args.target}
  Ports   : {args.ports}
  Log     : {args.log}
  Started : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
""")

    all_alerts = []

    # ── Phase 1: Network ────────────────────────────────
    if not args.skip_scan:
        all_alerts += phase_network(args.target, args.ports)
    else:
        print(Fore.YELLOW + "\n[~] Skipping network scan (--skip-scan)")

    # ── Phase 2: Processes ──────────────────────────────
    if not args.skip_procs:
        all_alerts += phase_processes()
    else:
        print(Fore.YELLOW + "\n[~] Skipping process monitor (--skip-procs)")

    # ── Phase 3: Logs ───────────────────────────────────
    if not args.skip_logs:
        all_alerts += phase_logs(args.log)
    else:
        print(Fore.YELLOW + "\n[~] Skipping log monitor (--skip-logs)")

    # ── Phase 4: Dispatch all alerts ────────────────────
    print(Fore.CYAN + Style.BRIGHT + "\n━━━  PHASE 4: ALERT DISPATCH  ━━━")
    if all_alerts:
        dispatch_batch(all_alerts)
    else:
        print(Fore.GREEN + "\n[+] No alerts to dispatch — system looks clean.")

    # ── Phase 5: Export & report ────────────────────────
    print(Fore.CYAN + Style.BRIGHT + "\n━━━  PHASE 5: EXPORT & REPORT  ━━━")
    export_unified_csv(all_alerts, SOC_CSV_FILE)

    report = generate_soc_report(
        all_alerts, args.target, args.log, SOC_REPORT_FILE
    )
    print("\n" + report)