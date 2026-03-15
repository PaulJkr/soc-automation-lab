import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import datetime
import socket
import queue
import sys
import os

# ── Import our lab modules ────────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(__file__))

try:
    from network_scanner import run_scan, detect_brute_force_targets, detect_reverse_shells as net_rs, export_csv as net_csv, generate_incident_report as net_report
    from process_monitor import scan_processes, detect_brute_force as proc_bf, detect_reverse_shells as proc_rs, export_csv as proc_csv, generate_incident_report as proc_report
    from log_monitor     import monitor_log, detect_brute_force as log_bf, detect_reverse_shells as log_rs, export_csv as log_csv, generate_incident_report as log_report
    from alert_system    import build_alert, alert_brute_force, alert_reverse_shell, dispatch_batch, generate_incident_report as alert_report
    MODULES_OK = True
except ImportError as e:
    MODULES_OK = False
    IMPORT_ERROR = str(e)

# ── Colour palette ────────────────────────────────────────────────────────────
BG        = "#080c10"
BG2       = "#0d1117"
BG3       = "#111820"
BORDER    = "#1e2d3d"
TEAL      = "#00d4ff"
GREEN     = "#00ff88"
AMBER     = "#ffaa00"
RED       = "#ff3355"
PURPLE    = "#9d5cff"
MUTED     = "#4a6580"
TEXT      = "#c9d8e8"
WHITE     = "#ffffff"

# Severity tag colours
TAGS = {
    "CRITICAL": RED,
    "HIGH":     AMBER,
    "MEDIUM":   TEAL,
    "LOW":      GREEN,
    "INFO":     MUTED,
    "SUCCESS":  GREEN,
    "HEADER":   WHITE,
    "LABEL":    MUTED,
    "CMD":      TEAL,
    "DIM":      MUTED,
}

# ── Config ────────────────────────────────────────────────────────────────────
DEFAULT_TARGET   = "192.168.56.102"
DEFAULT_PORTS    = "1-1000"
DEFAULT_LOG_FILE = "/var/log/auth.log"


# ═════════════════════════════════════════════════════════════════════════════
# OUTPUT QUEUE — threads write here; GUI reads safely
# ═════════════════════════════════════════════════════════════════════════════
output_queue = queue.Queue()

def qput(msg, tag="INFO"):
    """Push a (message, tag) tuple onto the output queue."""
    output_queue.put((msg, tag))

def qsep():
    qput("─" * 68, "DIM")


# ═════════════════════════════════════════════════════════════════════════════
# RUNNER FUNCTIONS  (each runs in its own thread)
# ═════════════════════════════════════════════════════════════════════════════

def _run_network(target, ports):
    qput(f"\n▶  NETWORK SCANNER  →  {target}  ports {ports}", "CMD")
    qsep()
    try:
        results = run_scan(target, ports)
        if not results:
            qput("  No hosts responded.", "MEDIUM")
            return []

        all_alerts = []
        for host, data in results.items():
            qput(f"  Host : {host}  [{data['state']}]", "HEADER")
            for proto, ports_d in data["protocols"].items():
                qput(f"  {'PORT':<10}{'STATE':<12}{'SERVICE':<16}VERSION", "LABEL")
                for port, info in ports_d.items():
                    tag = "CRITICAL" if info["state"] == "open" else "DIM"
                    ver = f"{info['product']} {info['version']}".strip()
                    qput(f"  {port:<10}{info['state']:<12}{info['name']:<16}{ver}", tag)

        qsep()
        bf = detect_brute_force_targets(results)
        rs = net_rs(results)

        for f in bf:
            qput(f"  [BRUTE-FORCE RISK]  {f['host']}:{f['port']}  {f['service']}", "HIGH")
            all_alerts.append(build_alert("brute_force_service_exposed","MEDIUM","network_scanner",{"host":f["host"],"port":f["port"]},f["finding"]))
        for f in rs:
            qput(f"  [C2 PORT OPEN]  {f['host']}:{f['port']}", "CRITICAL")
            all_alerts.append(build_alert("c2_port_open","HIGH","network_scanner",{"host":f["host"],"port":f["port"]},f["finding"]))

        if not bf and not rs:
            qput("  No immediate threats detected.", "SUCCESS")

        net_csv(results, "scan_results.csv")
        net_report(results, bf, rs, "incident_report.txt")
        qput("\n  ✔  scan_results.csv  +  incident_report.txt  saved", "SUCCESS")
        return all_alerts

    except Exception as e:
        qput(f"  [ERROR]  {e}", "CRITICAL")
        return []


def _run_processes():
    qput("\n▶  PROCESS MONITOR", "CMD")
    qsep()
    try:
        findings = scan_processes()
        flagged  = [f for f in findings if f["flags"]]
        clean    = [f for f in findings if not f["flags"]]
        qput(f"  Scanned : {len(findings)}  processes", "INFO")
        qput(f"  Flagged : {len(flagged)}", "HIGH" if flagged else "SUCCESS")
        qput(f"  Clean   : {len(clean)}", "SUCCESS")

        all_alerts = []
        if flagged:
            qsep()
            for f in flagged:
                sev = "CRITICAL" if "reverse_shell_port" in f["flags"] else "HIGH" if "high_cpu" in f["flags"] or "brute_force_target" in f["flags"] else "MEDIUM"
                qput(f"  PID {f['pid']:<7} {f['name']:<22} user={f['user']}", sev)
                for alert in f["alerts"]:
                    qput(f"           → {alert}", sev)
                all_alerts.append(build_alert("suspicious_process", sev, "process_monitor",
                    {"pid":f["pid"],"name":f["name"],"user":f["user"],"flags":f["flags"]},
                    f"pid={f['pid']} {f['name']}"))
        else:
            qput("  No suspicious processes detected.", "SUCCESS")

        proc_csv(findings, "process_scan_results.csv")
        proc_report(findings, "process_incident_report.txt")
        qput("\n  ✔  process_scan_results.csv  +  process_incident_report.txt  saved", "SUCCESS")
        return all_alerts

    except Exception as e:
        qput(f"  [ERROR]  {e}", "CRITICAL")
        return []


def _run_logs(log_file):
    qput(f"\n▶  LOG MONITOR  →  {log_file}", "CMD")
    qsep()
    try:
        events = monitor_log(log_file, tail=False)
        if not events:
            qput("  No matching events found.", "MEDIUM")
            return []

        qput(f"  Parsed {len(events)} security events", "INFO")
        qsep()

        for e in events:
            tag = {
                "failed_login":      "HIGH",
                "successful_login":  "SUCCESS",
                "root_login":        "CRITICAL",
                "new_user":          "CRITICAL",
                "sudo_use":          "MEDIUM",
                "reverse_shell_cmd": "CRITICAL",
                "invalid_user":      "HIGH",
            }.get(e["event"], "INFO")

            from log_monitor import extract_ip, extract_user
            ip   = extract_ip(e)   or ""
            user = extract_user(e) or ""
            qput(f"  [{e['event'].upper():<22}]  user={user:<16} ip={ip}", tag)

        qsep()
        all_alerts = []
        attackers = log_bf(events)
        rs_hits   = log_rs(events)

        for ip, count in attackers.items():
            qput(f"  [BRUTE FORCE]  {ip}  →  {count} attempts", "CRITICAL" if count >= 10 else "HIGH")
            all_alerts.append(alert_brute_force(ip, count, "log_monitor"))

        for hit in rs_hits:
            qput(f"  [REVERSE SHELL CMD]  {hit['raw'][:70]}", "CRITICAL")
            all_alerts.append(build_alert("reverse_shell_cmd","CRITICAL","log_monitor",{},hit["raw"]))

        from log_monitor import extract_ip as eip
        for e in [x for x in events if x["event"]=="new_user"]:
            qput(f"  [NEW USER CREATED]  {e['raw'][:60]}", "CRITICAL")
            all_alerts.append(build_alert("new_user_created","HIGH","log_monitor",{},e["raw"]))

        if not all_alerts:
            qput("  No threats detected in log.", "SUCCESS")

        log_csv(events, "log_events.csv")
        log_report(events, attackers, rs_hits, "log_incident_report.txt")
        qput("\n  ✔  log_events.csv  +  log_incident_report.txt  saved", "SUCCESS")
        return all_alerts

    except Exception as e:
        qput(f"  [ERROR]  {e}", "CRITICAL")
        return []


def _run_alert(all_alerts):
    qput("\n▶  ALERT DISPATCHER", "CMD")
    qsep()
    if not all_alerts:
        qput("  No alerts to dispatch.", "SUCCESS")
        return

    counts = {}
    for a in all_alerts:
        counts[a["severity"]] = counts.get(a["severity"], 0) + 1

    for sev in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]:
        if sev in counts:
            qput(f"  {sev:<10}  {counts[sev]}  alert(s)", sev)

    dispatch_batch(all_alerts)
    alert_report(all_alerts, "alert_incident_report.txt")
    qput("\n  ✔  alert_log.csv  +  alert_incident_report.txt  saved", "SUCCESS")


def _run_full(target, ports, log_file):
    qput("\n" + "═"*68, "CMD")
    qput("  SOC AUTOMATION — FULL PIPELINE", "HEADER")
    qput(f"  Target: {target}   Ports: {ports}   Log: {log_file}", "LABEL")
    qput("═"*68, "CMD")

    all_alerts = []
    all_alerts += _run_network(target, ports)
    all_alerts += _run_processes()
    all_alerts += _run_logs(log_file)
    _run_alert(all_alerts)

    qsep()
    qput("  PIPELINE COMPLETE", "SUCCESS")
    counts = {}
    for a in all_alerts:
        counts[a["severity"]] = counts.get(a["severity"],0)+1
    for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        if sev in counts:
            bar = "█" * counts[sev]
            qput(f"  {sev:<10} {counts[sev]:>3}  {bar}", sev)
    qput("═"*68, "CMD")


# ═════════════════════════════════════════════════════════════════════════════
# GUI CLASS
# ═════════════════════════════════════════════════════════════════════════════

class SOCDashboard(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SOC Automation Dashboard")
        self.geometry("1100x750")
        self.minsize(900, 600)
        self.configure(bg=BG)
        self._running = False
        self._build_ui()
        self._poll_queue()
        self._start_clock()

    # ── BUILD UI ─────────────────────────────────────────────────────────────
    def _build_ui(self):
        self._build_titlebar()
        self._build_config()
        self._build_buttons()
        self._build_output()
        self._build_statusbar()

    def _build_titlebar(self):
        bar = tk.Frame(self, bg=BG2, height=52)
        bar.pack(fill="x")
        bar.pack_propagate(False)

        tk.Label(bar, text="◈  SOCWATCH", bg=BG2, fg=TEAL,
                 font=("Courier", 16, "bold")).pack(side="left", padx=20, pady=14)
        tk.Label(bar, text="PYTHON SOC AUTOMATION DASHBOARD", bg=BG2, fg=MUTED,
                 font=("Courier", 9)).pack(side="left", pady=18)

        self.clock_lbl = tk.Label(bar, text="", bg=BG2, fg=MUTED, font=("Courier", 10))
        self.clock_lbl.pack(side="right", padx=20)

        self.status_lbl = tk.Label(bar, text="● READY", bg=BG2, fg=GREEN,
                                   font=("Courier", 10, "bold"))
        self.status_lbl.pack(side="right", padx=16)

        # top accent line
        tk.Frame(self, bg=TEAL, height=2).pack(fill="x")

    def _build_config(self):
        frame = tk.Frame(self, bg=BG2, pady=10)
        frame.pack(fill="x", padx=0)
        tk.Frame(frame, bg=BORDER, height=1).pack(fill="x")

        inner = tk.Frame(frame, bg=BG2)
        inner.pack(fill="x", padx=20, pady=10)

        # Target IP
        tk.Label(inner, text="TARGET IP", bg=BG2, fg=MUTED,
                 font=("Courier", 9)).grid(row=0, column=0, sticky="w", padx=(0,6))
        self.target_var = tk.StringVar(value=DEFAULT_TARGET)
        self._entry(inner, self.target_var, 18).grid(row=0, column=1, padx=(0,20))

        # Ports
        tk.Label(inner, text="PORTS", bg=BG2, fg=MUTED,
                 font=("Courier", 9)).grid(row=0, column=2, sticky="w", padx=(0,6))
        self.ports_var = tk.StringVar(value=DEFAULT_PORTS)
        self._entry(inner, self.ports_var, 10).grid(row=0, column=3, padx=(0,20))

        # Log file
        tk.Label(inner, text="LOG FILE", bg=BG2, fg=MUTED,
                 font=("Courier", 9)).grid(row=0, column=4, sticky="w", padx=(0,6))
        self.log_var = tk.StringVar(value=DEFAULT_LOG_FILE)
        self._entry(inner, self.log_var, 28).grid(row=0, column=5, padx=(0,20))

        # Clear button
        tk.Button(inner, text="CLEAR OUTPUT", bg=BG3, fg=MUTED,
                  font=("Courier", 9), relief="flat", bd=0,
                  activebackground=BORDER, activeforeground=TEXT,
                  cursor="hand2", command=self._clear_output,
                  padx=12, pady=4).grid(row=0, column=6, padx=(10,0))

        tk.Frame(frame, bg=BORDER, height=1).pack(fill="x")

    def _entry(self, parent, var, width):
        e = tk.Entry(parent, textvariable=var, width=width,
                     bg=BG3, fg=TEAL, insertbackground=TEAL,
                     font=("Courier", 10), relief="flat", bd=0,
                     highlightthickness=1, highlightbackground=BORDER,
                     highlightcolor=TEAL)
        return e

    def _build_buttons(self):
        frame = tk.Frame(self, bg=BG, pady=0)
        frame.pack(fill="x", padx=20, pady=(14, 8))

        buttons = [
            ("▶  NETWORK SCANNER",  TEAL,   self._btn_network),
            ("▶  PROCESS MONITOR",  PURPLE, self._btn_process),
            ("▶  LOG MONITOR",      AMBER,  self._btn_logs),
            ("▶  ALERT SYSTEM",     RED,    self._btn_alert),
            ("⚡  FULL PIPELINE",   GREEN,  self._btn_full),
        ]

        for i, (label, colour, cmd) in enumerate(buttons):
            is_full = label.startswith("⚡")
            btn = tk.Button(
                frame, text=label,
                bg=BG2 if not is_full else colour,
                fg=colour if not is_full else BG,
                font=("Courier", 10, "bold"),
                relief="flat", bd=0,
                activebackground=colour,
                activeforeground=BG,
                cursor="hand2",
                command=cmd,
                padx=16, pady=10,
                highlightthickness=1,
                highlightbackground=colour,
                highlightcolor=colour,
            )
            btn.pack(side="left", padx=(0,8) if i<4 else (16,0))

            # hover effects
            btn.bind("<Enter>", lambda e, b=btn, c=colour: b.configure(bg=c, fg=BG))
            btn.bind("<Leave>", lambda e, b=btn, c=colour, full=is_full:
                b.configure(bg=c if full else BG2, fg=BG if full else c))

    def _build_output(self):
        frame = tk.Frame(self, bg=BG)
        frame.pack(fill="both", expand=True, padx=20, pady=(0,0))

        # Header row
        hdr = tk.Frame(frame, bg=BG2, pady=6)
        hdr.pack(fill="x")
        tk.Label(hdr, text="  OUTPUT", bg=BG2, fg=MUTED,
                 font=("Courier", 9, "bold")).pack(side="left", padx=12)

        # Severity indicator pills
        self.pill_vars = {}
        for sev, colour in [("CRITICAL",RED),("HIGH",AMBER),("MEDIUM",TEAL),("LOW",GREEN)]:
            v = tk.StringVar(value=f"  {sev}: 0  ")
            lbl = tk.Label(hdr, textvariable=v, bg=BG2, fg=colour,
                           font=("Courier", 9, "bold"))
            lbl.pack(side="right", padx=6)
            self.pill_vars[sev] = v

        tk.Frame(frame, bg=BORDER, height=1).pack(fill="x")

        # Output text widget
        self.output = tk.Text(
            frame,
            bg=BG, fg=TEXT,
            font=("Courier", 11),
            relief="flat", bd=0,
            state="disabled",
            wrap="word",
            insertbackground=TEAL,
            selectbackground=BORDER,
            padx=16, pady=12,
            spacing1=1, spacing3=2,
        )
        self.output.pack(fill="both", expand=True)

        # Scrollbar
        scroll = tk.Scrollbar(frame, command=self.output.yview, bg=BG2,
                              troughcolor=BG3, relief="flat", bd=0, width=10)
        scroll.pack(side="right", fill="y")
        self.output.configure(yscrollcommand=scroll.set)

        # Configure colour tags
        for tag, colour in TAGS.items():
            self.output.tag_configure(tag, foreground=colour)
        self.output.tag_configure("HEADER", foreground=WHITE, font=("Courier", 11, "bold"))
        self.output.tag_configure("CMD",    foreground=TEAL,  font=("Courier", 11, "bold"))

        # Alert counters
        self._alert_counts = {"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0}

    def _build_statusbar(self):
        bar = tk.Frame(self, bg=BG2, height=28)
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)
        tk.Frame(bar, bg=BORDER, height=1).pack(fill="x")

        self.status_bar_lbl = tk.Label(bar, text=f"  Host: {socket.gethostname()}   |   Ready",
                                       bg=BG2, fg=MUTED, font=("Courier", 9), anchor="w")
        self.status_bar_lbl.pack(side="left", fill="x", expand=True, padx=6, pady=4)

        tk.Label(bar, text="Kali Linux  ·  python3  ·  nmap  ·  psutil  ",
                 bg=BG2, fg=MUTED, font=("Courier", 9)).pack(side="right", padx=6)

    # ── BUTTON HANDLERS ──────────────────────────────────────────────────────
    def _check_modules(self):
        if not MODULES_OK:
            self._write(f"[ERROR] Could not import lab modules:\n  {IMPORT_ERROR}\n\nMake sure all 5 .py files are in the same folder.", "CRITICAL")
            return False
        return True

    def _btn_network(self):
        if not self._check_modules(): return
        self._run_in_thread(_run_network, self.target_var.get(), self.ports_var.get())

    def _btn_process(self):
        if not self._check_modules(): return
        self._run_in_thread(_run_processes)

    def _btn_logs(self):
        if not self._check_modules(): return
        self._run_in_thread(_run_logs, self.log_var.get())

    def _btn_alert(self):
        if not self._check_modules(): return
        # dispatch a demo batch so the button is always useful
        def _demo():
            demo_alerts = [
                build_alert("demo_alert","MEDIUM","alert_system",{"note":"demo run"},"Dashboard test alert")
            ]
            _run_alert(demo_alerts)
        self._run_in_thread(_demo)

    def _btn_full(self):
        if not self._check_modules(): return
        self._run_in_thread(_run_full,
                            self.target_var.get(),
                            self.ports_var.get(),
                            self.log_var.get())

    # ── THREAD RUNNER ────────────────────────────────────────────────────────
    def _run_in_thread(self, fn, *args):
        if self._running:
            messagebox.showwarning("Busy", "A scan is already running. Please wait.")
            return
        self._running = True
        self._set_status("RUNNING", AMBER)
        t = threading.Thread(target=self._thread_wrapper, args=(fn, *args), daemon=True)
        t.start()

    def _thread_wrapper(self, fn, *args):
        try:
            fn(*args)
        except Exception as e:
            qput(f"\n[UNHANDLED ERROR]  {e}", "CRITICAL")
        finally:
            self._running = False
            qput(f"\n  Finished at {datetime.datetime.now().strftime('%H:%M:%S')}\n", "DIM")
            self.after(0, lambda: self._set_status("READY", GREEN))

    # ── OUTPUT WRITER ─────────────────────────────────────────────────────────
    def _write(self, msg, tag="INFO"):
        self.output.configure(state="normal")
        self.output.insert("end", msg + "\n", tag)
        self.output.see("end")
        self.output.configure(state="disabled")

        # Update severity pill counts
        for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
            if sev in tag or sev in msg:
                self._alert_counts[sev] += 1
                self.pill_vars[sev].set(f"  {sev}: {self._alert_counts[sev]}  ")

    def _clear_output(self):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.configure(state="disabled")
        self._alert_counts = {"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0}
        for sev in self._alert_counts:
            self.pill_vars[sev].set(f"  {sev}: 0  ")

    # ── QUEUE POLLER ─────────────────────────────────────────────────────────
    def _poll_queue(self):
        try:
            while True:
                msg, tag = output_queue.get_nowait()
                self._write(msg, tag)
                self.status_bar_lbl.configure(text=f"  {msg.strip()[:90]}")
        except queue.Empty:
            pass
        self.after(50, self._poll_queue)

    # ── CLOCK ─────────────────────────────────────────────────────────────────
    def _start_clock(self):
        def tick():
            self.clock_lbl.configure(
                text=datetime.datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))
            self.after(1000, tick)
        tick()

    # ── STATUS ────────────────────────────────────────────────────────────────
    def _set_status(self, text, colour):
        self.status_lbl.configure(text=f"● {text}", fg=colour)


# ═════════════════════════════════════════════════════════════════════════════
# ENTRY POINT
# ═════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    app = SOCDashboard()
    app.mainloop()