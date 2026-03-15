"""
soc_dashboard.py
SOC Automation Dashboard — Python GUI with Visual Report Viewer

Two tabs:
  1. TERMINAL  — run scans, see coloured live output
  2. REPORTS   — visual risk dashboard: charts, heat maps, risk tables

Requirements: pip3 install python-nmap psutil requests colorama
Run with:     python3 soc_dashboard.py
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, font as tkfont
import threading
import datetime
import socket
import queue
import sys
import os
import csv
import json
import math

sys.path.insert(0, os.path.dirname(__file__))

try:
    from network_scanner import (run_scan, detect_brute_force_targets,
                                  detect_reverse_shells as net_rs,
                                  export_csv as net_csv,
                                  generate_incident_report as net_report)
    from process_monitor import (scan_processes, detect_brute_force as proc_bf,
                                  detect_reverse_shells as proc_rs,
                                  export_csv as proc_csv,
                                  generate_incident_report as proc_report)
    from log_monitor     import (monitor_log, detect_brute_force as log_bf,
                                  detect_reverse_shells as log_rs,
                                  export_csv as log_csv,
                                  generate_incident_report as log_report)
    from alert_system    import (build_alert, alert_brute_force,
                                  alert_reverse_shell, dispatch_batch,
                                  generate_incident_report as alert_report)
    MODULES_OK = True
except ImportError as e:
    MODULES_OK = False
    IMPORT_ERROR = str(e)

# ── Palette ───────────────────────────────────────────────────────────────────
BG      = "#080c10"
BG2     = "#0d1117"
BG3     = "#111820"
BORDER  = "#1e2d3d"
TEAL    = "#00d4ff"
GREEN   = "#00ff88"
AMBER   = "#ffaa00"
RED     = "#ff3355"
PURPLE  = "#9d5cff"
MUTED   = "#4a6580"
TEXT    = "#c9d8e8"
WHITE   = "#ffffff"

SEV_COLOUR = {
    "CRITICAL": RED,
    "HIGH":     AMBER,
    "MEDIUM":   TEAL,
    "LOW":      GREEN,
    "INFO":     MUTED,
    "CLEAN":    GREEN,
}

TAGS = {
    "CRITICAL":"#ff3355","HIGH":"#ffaa00","MEDIUM":"#00d4ff",
    "LOW":"#00ff88","SUCCESS":"#00ff88","HEADER":"#ffffff",
    "LABEL":"#4a6580","CMD":"#00d4ff","DIM":"#4a6580","INFO":"#c9d8e8",
}

DEFAULT_TARGET   = "192.168.56.102"
DEFAULT_PORTS    = "1-1000"
DEFAULT_LOG_FILE = "/var/log/auth.log"

output_queue = queue.Queue()

def qput(msg, tag="INFO"):
    output_queue.put((msg, tag))

def qsep():
    qput("─" * 68, "DIM")


# ═════════════════════════════════════════════════════════════════════════════
# RUNNER FUNCTIONS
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
                sev = ("CRITICAL" if "reverse_shell_port" in f["flags"]
                       else "HIGH"   if "high_cpu" in f["flags"] or "brute_force_target" in f["flags"]
                       else "MEDIUM")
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
            tag = {"failed_login":"HIGH","successful_login":"SUCCESS",
                   "root_login":"CRITICAL","new_user":"CRITICAL",
                   "sudo_use":"MEDIUM","reverse_shell_cmd":"CRITICAL",
                   "invalid_user":"HIGH"}.get(e["event"], "INFO")
            from log_monitor import extract_ip, extract_user
            ip   = extract_ip(e)   or ""
            user = extract_user(e) or ""
            qput(f"  [{e['event'].upper():<22}]  user={user:<16} ip={ip}", tag)
        qsep()
        all_alerts = []
        attackers = log_bf(events)
        rs_hits   = log_rs(events)
        for ip, count in attackers.items():
            qput(f"  [BRUTE FORCE]  {ip}  →  {count} attempts", "CRITICAL" if count>=10 else "HIGH")
            all_alerts.append(alert_brute_force(ip, count, "log_monitor"))
        for hit in rs_hits:
            qput(f"  [REVERSE SHELL CMD]  {hit['raw'][:70]}", "CRITICAL")
            all_alerts.append(build_alert("reverse_shell_cmd","CRITICAL","log_monitor",{},hit["raw"]))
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
        counts[a["severity"]] = counts.get(a["severity"],0)+1
    for sev in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]:
        if sev in counts:
            qput(f"  {sev:<10}  {counts[sev]}  alert(s)", sev)
    dispatch_batch(all_alerts)
    alert_report(all_alerts, "alert_incident_report.txt")
    qput("\n  ✔  alert_log.csv  +  alert_incident_report.txt  saved", "SUCCESS")


def _run_full(target, ports, log_file):
    qput("\n"+"═"*68, "CMD")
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
# CANVAS DRAWING HELPERS
# ═════════════════════════════════════════════════════════════════════════════

def draw_bar_chart(canvas, data, w, h, title=""):
    """data = [(label, value, colour), ...]"""
    canvas.delete("all")
    if not data:
        canvas.create_text(w//2, h//2, text="No data yet — run a scan first",
                           fill=MUTED, font=("Courier", 10))
        return

    pad_l, pad_r, pad_t, pad_b = 50, 20, 30, 40
    chart_w = w - pad_l - pad_r
    chart_h = h - pad_t - pad_b
    max_val  = max(v for _, v, _ in data) or 1

    if title:
        canvas.create_text(w//2, 12, text=title, fill=TEXT,
                           font=("Courier", 10, "bold"))

    # Grid lines
    for i in range(5):
        y = pad_t + chart_h - (i / 4) * chart_h
        val = int((i / 4) * max_val)
        canvas.create_line(pad_l, y, w-pad_r, y, fill=BORDER, dash=(4,4))
        canvas.create_text(pad_l-4, y, text=str(val), fill=MUTED,
                           font=("Courier", 8), anchor="e")

    bar_w = chart_w / (len(data) * 1.5 + 0.5)
    gap   = bar_w * 0.5

    for i, (label, value, colour) in enumerate(data):
        x0 = pad_l + gap + i * (bar_w + gap)
        bar_h_px = (value / max_val) * chart_h
        y0 = pad_t + chart_h - bar_h_px
        y1 = pad_t + chart_h

        # Bar glow
        canvas.create_rectangle(x0-1, y0-1, x0+bar_w+1, y1+1,
                                 fill="", outline=colour+"44" if len(colour)==7 else colour)
        canvas.create_rectangle(x0, y0, x0+bar_w, y1,
                                 fill=colour+"33" if len(colour)==7 else colour,
                                 outline=colour)

        # Value label
        if value > 0:
            canvas.create_text(x0 + bar_w/2, y0-6, text=str(value),
                                fill=colour, font=("Courier", 9, "bold"))

        # X label
        canvas.create_text(x0 + bar_w/2, pad_t+chart_h+14, text=label,
                            fill=MUTED, font=("Courier", 8))


def draw_risk_gauge(canvas, value, max_val, w, h, label="", colour=RED):
    """Semi-circle gauge."""
    canvas.delete("all")
    cx, cy = w//2, int(h*0.72)
    r = min(cx-10, cy-10)

    # Track arc
    canvas.create_arc(cx-r, cy-r, cx+r, cy+r,
                      start=0, extent=180, style="arc",
                      outline=BORDER, width=8)

    # Value arc
    pct   = min(value / max_val, 1.0) if max_val else 0
    angle = pct * 180
    if angle > 0:
        canvas.create_arc(cx-r, cy-r, cx+r, cy+r,
                          start=0, extent=angle, style="arc",
                          outline=colour, width=8)

    # Needle
    rad   = math.radians(180 - angle)
    nx    = cx + int((r-14) * math.cos(rad))
    ny    = cy - int((r-14) * math.sin(rad))
    canvas.create_line(cx, cy, nx, ny, fill=colour, width=2)
    canvas.create_oval(cx-4, cy-4, cx+4, cy+4, fill=colour, outline="")

    # Number
    canvas.create_text(cx, cy-24, text=str(value),
                       fill=colour, font=("Courier", 20, "bold"))
    canvas.create_text(cx, cy-6, text=f"/ {max_val}",
                       fill=MUTED, font=("Courier", 9))
    if label:
        canvas.create_text(cx, h-10, text=label,
                           fill=MUTED, font=("Courier", 9))


def draw_donut(canvas, data, w, h, title=""):
    """data = [(label, value, colour), ...]"""
    canvas.delete("all")
    total = sum(v for _, v, _ in data) or 1
    cx, cy = w//2, h//2
    r_out  = min(cx, cy) - 20
    r_in   = r_out * 0.55

    if title:
        canvas.create_text(cx, 12, text=title, fill=TEXT,
                           font=("Courier", 10, "bold"))

    if total == 0 or not data:
        canvas.create_text(cx, cy, text="No data", fill=MUTED, font=("Courier", 10))
        return

    start = 90  # start from top
    for label, value, colour in data:
        if value == 0:
            continue
        extent = (value / total) * 360
        canvas.create_arc(cx-r_out, cy-r_out, cx+r_out, cy+r_out,
                          start=start, extent=extent,
                          fill=colour+"22", outline=colour, width=2)
        # Mid-angle label line
        mid_rad = math.radians(-(start + extent/2 - 90))
        lx = cx + int((r_out+12) * math.cos(mid_rad))
        ly = cy - int((r_out+12) * math.sin(mid_rad))
        if value > 0:
            canvas.create_text(lx, ly, text=f"{value}",
                                fill=colour, font=("Courier", 9, "bold"))
        start += extent

    # Centre hole
    canvas.create_oval(cx-r_in, cy-r_in, cx+r_in, cy+r_in,
                       fill=BG2, outline=BG3)
    canvas.create_text(cx, cy-8,  text=str(total), fill=TEXT,
                       font=("Courier", 16, "bold"))
    canvas.create_text(cx, cy+10, text="total", fill=MUTED,
                       font=("Courier", 9))


# ═════════════════════════════════════════════════════════════════════════════
# REPORT VIEWER
# ═════════════════════════════════════════════════════════════════════════════

class ReportViewer(tk.Frame):
    """Visual report tab — reads CSV/txt output files and renders them."""

    def __init__(self, parent):
        super().__init__(parent, bg=BG)
        self._build()

    def _build(self):
        # ── Top toolbar ──────────────────────────────────────────────────────
        toolbar = tk.Frame(self, bg=BG2, pady=8)
        toolbar.pack(fill="x")
        tk.Frame(toolbar, bg=BORDER, height=1).pack(fill="x", side="bottom")

        tk.Label(toolbar, text="  VISUAL REPORT VIEWER", bg=BG2, fg=MUTED,
                 font=("Courier", 9, "bold")).pack(side="left", padx=12)

        tk.Button(toolbar, text="⟳  REFRESH REPORTS", bg=BG3, fg=TEAL,
                  font=("Courier", 9, "bold"), relief="flat", bd=0,
                  activebackground=TEAL, activeforeground=BG,
                  cursor="hand2", command=self.refresh,
                  padx=14, pady=4,
                  highlightthickness=1, highlightbackground=TEAL,
                  highlightcolor=TEAL).pack(side="right", padx=12)

        self.last_refresh = tk.Label(toolbar, text="Not loaded yet",
                                     bg=BG2, fg=MUTED, font=("Courier", 9))
        self.last_refresh.pack(side="right", padx=12)

        # ── Sub-tabs ─────────────────────────────────────────────────────────
        style = ttk.Style()
        style.theme_use("default")
        style.configure("Report.TNotebook",       background=BG,  borderwidth=0)
        style.configure("Report.TNotebook.Tab",   background=BG2, foreground=MUTED,
                        font=("Courier", 9, "bold"), padding=[14,6],
                        borderwidth=0)
        style.map("Report.TNotebook.Tab",
                  background=[("selected", BG3)],
                  foreground=[("selected", TEAL)])

        self.nb = ttk.Notebook(self, style="Report.TNotebook")
        self.nb.pack(fill="both", expand=True, padx=0, pady=0)

        # Build each sub-tab
        self._build_overview_tab()
        self._build_network_tab()
        self._build_process_tab()
        self._build_log_tab()
        self._build_alerts_tab()

    # ── OVERVIEW TAB ─────────────────────────────────────────────────────────
    def _build_overview_tab(self):
        frame = tk.Frame(self.nb, bg=BG)
        self.nb.add(frame, text="  OVERVIEW  ")

        # 3 gauges row
        gauge_row = tk.Frame(frame, bg=BG)
        gauge_row.pack(fill="x", padx=16, pady=(14,0))

        self.gauge_ports   = self._gauge_card(gauge_row, "OPEN PORTS",   RED)
        self.gauge_procs   = self._gauge_card(gauge_row, "FLAGGED PROCS",AMBER)
        self.gauge_events  = self._gauge_card(gauge_row, "LOG EVENTS",   PURPLE)
        self.gauge_alerts  = self._gauge_card(gauge_row, "TOTAL ALERTS", TEAL)

        # Chart row
        chart_row = tk.Frame(frame, bg=BG)
        chart_row.pack(fill="both", expand=True, padx=16, pady=14)

        # Bar chart — alerts by severity
        left = tk.Frame(chart_row, bg=BG2, bd=0, highlightthickness=1,
                        highlightbackground=BORDER)
        left.pack(side="left", fill="both", expand=True, padx=(0,8))
        tk.Label(left, text="ALERTS BY SEVERITY", bg=BG2, fg=MUTED,
                 font=("Courier", 9, "bold")).pack(pady=(10,0))
        self.bar_canvas = tk.Canvas(left, bg=BG2, highlightthickness=0, height=200)
        self.bar_canvas.pack(fill="both", expand=True, padx=10, pady=(4,10))

        # Donut — alerts by source
        right = tk.Frame(chart_row, bg=BG2, bd=0, highlightthickness=1,
                         highlightbackground=BORDER)
        right.pack(side="left", fill="both", expand=True)
        tk.Label(right, text="ALERTS BY SOURCE", bg=BG2, fg=MUTED,
                 font=("Courier", 9, "bold")).pack(pady=(10,0))
        self.donut_canvas = tk.Canvas(right, bg=BG2, highlightthickness=0, height=200)
        self.donut_canvas.pack(fill="both", expand=True, padx=10, pady=(4,10))

        self.overview_frame = frame

    def _gauge_card(self, parent, label, colour):
        card = tk.Frame(parent, bg=BG2, highlightthickness=1,
                        highlightbackground=BORDER)
        card.pack(side="left", fill="both", expand=True, padx=(0,8))
        tk.Label(card, text=label, bg=BG2, fg=MUTED,
                 font=("Courier", 8, "bold")).pack(pady=(8,0))
        c = tk.Canvas(card, bg=BG2, highlightthickness=0, height=110)
        c.pack(fill="x", padx=6, pady=(0,8))
        # store colour for later
        c._colour = colour
        c._label  = label
        return c

    # ── NETWORK TAB ──────────────────────────────────────────────────────────
    def _build_network_tab(self):
        frame = tk.Frame(self.nb, bg=BG)
        self.nb.add(frame, text="  NETWORK  ")

        tk.Label(frame, text="OPEN PORTS — RISK HEAT MAP", bg=BG, fg=MUTED,
                 font=("Courier", 9, "bold")).pack(pady=(12,4), padx=16, anchor="w")

        # Scrollable port table
        cols = ("PORT","SERVICE","STATE","VERSION","RISK")
        self.net_tree = self._risk_tree(frame, cols)
        self.net_tree.pack(fill="both", expand=True, padx=16, pady=(0,14))

    # ── PROCESS TAB ──────────────────────────────────────────────────────────
    def _build_process_tab(self):
        frame = tk.Frame(self.nb, bg=BG)
        self.nb.add(frame, text="  PROCESSES  ")

        tk.Label(frame, text="FLAGGED PROCESSES", bg=BG, fg=MUTED,
                 font=("Courier", 9, "bold")).pack(pady=(12,4), padx=16, anchor="w")

        cols = ("PID","NAME","USER","CPU%","MEM%","FLAGS","SEVERITY")
        self.proc_tree = self._risk_tree(frame, cols)
        self.proc_tree.pack(fill="both", expand=True, padx=16, pady=(0,14))

    # ── LOG TAB ──────────────────────────────────────────────────────────────
    def _build_log_tab(self):
        frame = tk.Frame(self.nb, bg=BG)
        self.nb.add(frame, text="  LOG EVENTS  ")

        # Summary stats row
        self.log_stats_frame = tk.Frame(frame, bg=BG)
        self.log_stats_frame.pack(fill="x", padx=16, pady=(12,8))

        tk.Label(frame, text="AUTH.LOG EVENTS — CLASSIFIED", bg=BG, fg=MUTED,
                 font=("Courier", 9, "bold")).pack(pady=(0,4), padx=16, anchor="w")

        cols = ("TIMESTAMP","EVENT","USER","IP ADDRESS","SEVERITY")
        self.log_tree = self._risk_tree(frame, cols)
        self.log_tree.pack(fill="both", expand=True, padx=16, pady=(0,14))

    # ── ALERTS TAB ───────────────────────────────────────────────────────────
    def _build_alerts_tab(self):
        frame = tk.Frame(self.nb, bg=BG)
        self.nb.add(frame, text="  ALERTS  ")

        tk.Label(frame, text="DISPATCHED ALERTS — FULL AUDIT TRAIL", bg=BG, fg=MUTED,
                 font=("Courier", 9, "bold")).pack(pady=(12,4), padx=16, anchor="w")

        cols = ("TIME","SEVERITY","EVENT","SOURCE","DETAILS")
        self.alert_tree = self._risk_tree(frame, cols)
        self.alert_tree.pack(fill="both", expand=True, padx=16, pady=(0,14))

    # ── RISK TREE ─────────────────────────────────────────────────────────────
    def _risk_tree(self, parent, cols):
        wrap = tk.Frame(parent, bg=BG2, highlightthickness=1,
                        highlightbackground=BORDER)

        style = ttk.Style()
        uid = f"Risk{id(wrap)}.Treeview"
        style.configure(uid,
            background=BG2, foreground=TEXT, fieldbackground=BG2,
            font=("Courier", 10), rowheight=26,
            borderwidth=0, relief="flat")
        style.configure(f"{uid}.Heading",
            background=BG3, foreground=MUTED,
            font=("Courier", 9, "bold"), relief="flat", borderwidth=0)
        style.map(uid,
            background=[("selected", BORDER)],
            foreground=[("selected", WHITE)])

        tree = ttk.Treeview(wrap, columns=cols, show="headings",
                             style=uid, selectmode="browse")

        for col in cols:
            tree.heading(col, text=col)
            w = {"SEVERITY":90,"RISK":90,"FLAGS":140,"DETAILS":260,
                 "EVENT":160,"VERSION":130,"USER":100,"NAME":120,
                 "IP ADDRESS":120,"TIMESTAMP":150}.get(col, 80)
            tree.column(col, width=w, minwidth=50)

        sb = tk.Scrollbar(wrap, orient="vertical", command=tree.yview,
                          bg=BG3, troughcolor=BG3, relief="flat", bd=0, width=8)
        tree.configure(yscrollcommand=sb.set)

        # Severity colour tags
        for sev, col in [("CRITICAL",RED),("HIGH",AMBER),
                          ("MEDIUM",TEAL),("LOW",GREEN),("INFO",MUTED)]:
            tree.tag_configure(sev, foreground=col)
        tree.tag_configure("CLEAN", foreground=GREEN)
        tree.tag_configure("ALT",   background=BG3)

        sb.pack(side="right", fill="y")
        tree.pack(fill="both", expand=True)
        return tree

    # ── REFRESH ───────────────────────────────────────────────────────────────
    def refresh(self):
        """Read all output CSV/JSON files and repopulate every tab."""
        self._load_network()
        self._load_processes()
        self._load_logs()
        self._load_alerts()
        self._refresh_overview()
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        self.last_refresh.configure(text=f"Last refresh: {ts}")

    def _read_csv(self, path):
        if not os.path.exists(path):
            return []
        with open(path, newline="", errors="replace") as f:
            return list(csv.DictReader(f))

    def _read_json(self, path):
        if not os.path.exists(path):
            return []
        try:
            with open(path) as f:
                return json.load(f)
        except Exception:
            return []

    # ── Network ───────────────────────────────────────────────────────────────
    def _load_network(self):
        for row in self.net_tree.get_children():
            self.net_tree.delete(row)

        rows = self._read_csv("scan_results.csv")
        C2_PORTS   = {4444,4445,1234,31337,8888,9999,6666,5555}
        BRUTE_PORTS= {21,22,23,3306,3389,5900}

        for i, r in enumerate(rows):
            if r.get("state","") != "open":
                continue
            try:
                p = int(r.get("port",0))
            except ValueError:
                p = 0

            if p in C2_PORTS:
                risk, sev = "C2 / REVERSE SHELL", "CRITICAL"
            elif p in BRUTE_PORTS:
                risk, sev = "BRUTE-FORCE TARGET", "HIGH"
            elif r.get("service","") in ("telnet","rsh","rlogin","rexecd"):
                risk, sev = "UNENCRYPTED SERVICE", "HIGH"
            elif r.get("service",""):
                risk, sev = "OPEN PORT", "MEDIUM"
            else:
                risk, sev = "UNKNOWN SERVICE", "MEDIUM"

            tag = sev if i%2==0 else sev+"_alt"
            self.net_tree.tag_configure(sev+"_alt", foreground=SEV_COLOUR.get(sev,TEXT), background=BG3)

            self.net_tree.insert("", "end", tags=(sev,), values=(
                f"{r.get('port','')}/{r.get('protocol','')}",
                r.get("service",""),
                r.get("state",""),
                f"{r.get('product','')} {r.get('version','')}".strip(),
                risk,
            ))

    # ── Processes ─────────────────────────────────────────────────────────────
    def _load_processes(self):
        for row in self.proc_tree.get_children():
            self.proc_tree.delete(row)

        rows = self._read_csv("process_scan_results.csv")
        for i, r in enumerate(rows):
            flags = r.get("flags","clean")
            if flags == "clean":
                continue  # only show flagged

            if "reverse_shell_port" in flags:
                sev = "CRITICAL"
            elif "high_cpu" in flags or "brute_force_target" in flags:
                sev = "HIGH"
            else:
                sev = "MEDIUM"

            alt = BG3 if i%2==0 else BG2
            tag_name = sev+str(i)
            self.proc_tree.tag_configure(tag_name,
                foreground=SEV_COLOUR.get(sev,TEXT), background=alt)

            self.proc_tree.insert("", "end", tags=(tag_name,), values=(
                r.get("pid",""),
                r.get("name",""),
                r.get("user",""),
                r.get("cpu_pct",""),
                r.get("mem_pct",""),
                flags,
                sev,
            ))

        if not self.proc_tree.get_children():
            self.proc_tree.insert("", "end", tags=("CLEAN",),
                values=("—","No flagged processes","","","","","CLEAN"))

    # ── Logs ──────────────────────────────────────────────────────────────────
    def _load_logs(self):
        for row in self.log_tree.get_children():
            self.log_tree.delete(row)

        # Clear log stats
        for w in self.log_stats_frame.winfo_children():
            w.destroy()

        rows = self._read_csv("log_events.csv")
        counts = {}

        SEV_MAP = {
            "failed_login":"HIGH","invalid_user":"HIGH",
            "root_login":"CRITICAL","new_user":"CRITICAL",
            "reverse_shell_cmd":"CRITICAL",
            "sudo_use":"MEDIUM","successful_login":"LOW",
        }

        for i, r in enumerate(rows):
            event = r.get("event","")
            sev   = SEV_MAP.get(event, "INFO")
            counts[sev] = counts.get(sev,0)+1

            alt = BG3 if i%2==0 else BG2
            tag_name = sev+str(i)
            self.log_tree.tag_configure(tag_name,
                foreground=SEV_COLOUR.get(sev,TEXT), background=alt)

            ts = r.get("timestamp","")[:19].replace("T"," ")
            self.log_tree.insert("", "end", tags=(tag_name,), values=(
                ts, event,
                r.get("user",""),
                r.get("ip",""),
                sev,
            ))

        # Stats pills
        for sev in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]:
            if sev in counts:
                c = counts[sev]
                col = SEV_COLOUR.get(sev, MUTED)
                pill = tk.Frame(self.log_stats_frame, bg=BG2,
                                highlightthickness=1, highlightbackground=col)
                pill.pack(side="left", padx=(0,10))
                tk.Label(pill, text=f"  {sev}  ", bg=BG2, fg=col,
                         font=("Courier", 9, "bold")).pack(side="left", padx=4, pady=4)
                tk.Label(pill, text=f" {c} ", bg=col, fg=BG,
                         font=("Courier", 9, "bold")).pack(side="left")

        if not rows:
            self.log_tree.insert("", "end", tags=("INFO",),
                values=("—","No log events loaded","","","—"))

    # ── Alerts ────────────────────────────────────────────────────────────────
    def _load_alerts(self):
        for row in self.alert_tree.get_children():
            self.alert_tree.delete(row)

        alerts = self._read_json("alert_log.json")
        for i, a in enumerate(alerts):
            sev = a.get("severity","INFO")
            alt = BG3 if i%2==0 else BG2
            tag_name = sev+str(i)
            self.alert_tree.tag_configure(tag_name,
                foreground=SEV_COLOUR.get(sev,TEXT), background=alt)

            ts = a.get("timestamp","")[:19].replace("T"," ")
            details = json.dumps(a.get("details",{}))[:60]
            self.alert_tree.insert("", "end", tags=(tag_name,), values=(
                ts,
                sev,
                a.get("event",""),
                a.get("source",""),
                details,
            ))

        if not alerts:
            self.alert_tree.insert("", "end", tags=("INFO",),
                values=("—","No alerts logged yet","","","Run a scan first"))

    # ── Overview charts ───────────────────────────────────────────────────────
    def _refresh_overview(self):
        # Count data from CSV files
        net_rows   = self._read_csv("scan_results.csv")
        proc_rows  = self._read_csv("process_scan_results.csv")
        log_rows   = self._read_csv("log_events.csv")
        alerts     = self._read_json("alert_log.json")

        open_ports    = sum(1 for r in net_rows  if r.get("state")=="open")
        flagged_procs = sum(1 for r in proc_rows if r.get("flags","clean")!="clean")
        log_events    = len(log_rows)
        total_alerts  = len(alerts)

        # Update gauges
        self.overview_frame.update_idletasks()
        for canvas, val, max_v, lbl in [
            (self.gauge_ports,  open_ports,    20,  "open ports"),
            (self.gauge_procs,  flagged_procs, 10,  "flagged"),
            (self.gauge_events, log_events,    50,  "events"),
            (self.gauge_alerts, total_alerts,  20,  "alerts"),
        ]:
            w = canvas.winfo_width()  or 120
            h = canvas.winfo_height() or 110
            draw_risk_gauge(canvas, val, max_v, w, h, lbl, canvas._colour)

        # Bar chart — severity counts
        sev_counts = {}
        for a in alerts:
            s = a.get("severity","INFO")
            sev_counts[s] = sev_counts.get(s,0)+1

        bar_data = [(s, sev_counts.get(s,0), SEV_COLOUR.get(s,MUTED))
                    for s in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]]

        w = self.bar_canvas.winfo_width()  or 300
        h = self.bar_canvas.winfo_height() or 200
        draw_bar_chart(self.bar_canvas, bar_data, w, h)

        # Donut — source counts
        src_counts = {}
        for a in alerts:
            s = a.get("source","unknown")
            src_counts[s] = src_counts.get(s,0)+1

        src_colours = {
            "network_scanner": TEAL,
            "process_monitor": PURPLE,
            "log_monitor":     AMBER,
            "alert_system":    RED,
        }
        donut_data = [(s, c, src_colours.get(s, MUTED))
                      for s, c in src_counts.items()]

        w = self.donut_canvas.winfo_width()  or 200
        h = self.donut_canvas.winfo_height() or 200
        draw_donut(self.donut_canvas, donut_data, w, h)


# ═════════════════════════════════════════════════════════════════════════════
# MAIN DASHBOARD
# ═════════════════════════════════════════════════════════════════════════════

class SOCDashboard(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SOC Automation Dashboard")
        self.geometry("1180x780")
        self.minsize(960, 640)
        self.configure(bg=BG)
        self._running = False
        self._build_ui()
        self._poll_queue()
        self._start_clock()

    def _build_ui(self):
        self._build_titlebar()
        self._build_config()
        self._build_buttons()
        self._build_tabs()
        self._build_statusbar()

    def _build_titlebar(self):
        bar = tk.Frame(self, bg=BG2, height=52)
        bar.pack(fill="x")
        bar.pack_propagate(False)
        tk.Label(bar, text="◈  SOCWATCH", bg=BG2, fg=TEAL,
                 font=("Courier", 16, "bold")).pack(side="left", padx=20, pady=14)
        tk.Label(bar, text="PYTHON SOC AUTOMATION DASHBOARD", bg=BG2, fg=MUTED,
                 font=("Courier", 9)).pack(side="left", pady=18)
        self.clock_lbl = tk.Label(bar, text="", bg=BG2, fg=MUTED, font=("Courier",10))
        self.clock_lbl.pack(side="right", padx=20)
        self.status_lbl = tk.Label(bar, text="● READY", bg=BG2, fg=GREEN,
                                   font=("Courier", 10, "bold"))
        self.status_lbl.pack(side="right", padx=16)
        tk.Frame(self, bg=TEAL, height=2).pack(fill="x")

    def _build_config(self):
        frame = tk.Frame(self, bg=BG2, pady=0)
        frame.pack(fill="x")
        tk.Frame(frame, bg=BORDER, height=1).pack(fill="x", side="bottom")
        inner = tk.Frame(frame, bg=BG2)
        inner.pack(fill="x", padx=20, pady=10)

        tk.Label(inner, text="TARGET IP", bg=BG2, fg=MUTED,
                 font=("Courier",9)).grid(row=0,column=0,sticky="w",padx=(0,6))
        self.target_var = tk.StringVar(value=DEFAULT_TARGET)
        self._entry(inner, self.target_var, 18).grid(row=0,column=1,padx=(0,20))

        tk.Label(inner, text="PORTS", bg=BG2, fg=MUTED,
                 font=("Courier",9)).grid(row=0,column=2,sticky="w",padx=(0,6))
        self.ports_var = tk.StringVar(value=DEFAULT_PORTS)
        self._entry(inner, self.ports_var, 10).grid(row=0,column=3,padx=(0,20))

        tk.Label(inner, text="LOG FILE", bg=BG2, fg=MUTED,
                 font=("Courier",9)).grid(row=0,column=4,sticky="w",padx=(0,6))
        self.log_var = tk.StringVar(value=DEFAULT_LOG_FILE)
        self._entry(inner, self.log_var, 28).grid(row=0,column=5,padx=(0,20))

        tk.Button(inner, text="CLEAR OUTPUT", bg=BG3, fg=MUTED,
                  font=("Courier",9), relief="flat", bd=0,
                  activebackground=BORDER, activeforeground=TEXT,
                  cursor="hand2", command=self._clear_output,
                  padx=12, pady=4).grid(row=0,column=6,padx=(10,0))

    def _entry(self, parent, var, width):
        return tk.Entry(parent, textvariable=var, width=width,
                        bg=BG3, fg=TEAL, insertbackground=TEAL,
                        font=("Courier",10), relief="flat", bd=0,
                        highlightthickness=1, highlightbackground=BORDER,
                        highlightcolor=TEAL)

    def _build_buttons(self):
        frame = tk.Frame(self, bg=BG)
        frame.pack(fill="x", padx=20, pady=(12,8))

        buttons = [
            ("▶  NETWORK SCANNER",  TEAL,   self._btn_network),
            ("▶  PROCESS MONITOR",  PURPLE, self._btn_process),
            ("▶  LOG MONITOR",      AMBER,  self._btn_logs),
            ("▶  ALERT SYSTEM",     RED,    self._btn_alert),
            ("⚡  FULL PIPELINE",   GREEN,  self._btn_full),
        ]

        for i, (label, colour, cmd) in enumerate(buttons):
            is_full = label.startswith("⚡")
            btn = tk.Button(frame, text=label,
                bg=colour if is_full else BG2,
                fg=BG     if is_full else colour,
                font=("Courier",10,"bold"), relief="flat", bd=0,
                activebackground=colour, activeforeground=BG,
                cursor="hand2", command=cmd,
                padx=16, pady=10,
                highlightthickness=1,
                highlightbackground=colour, highlightcolor=colour)
            btn.pack(side="left", padx=(0,8) if i<4 else (16,0))
            btn.bind("<Enter>", lambda e,b=btn,c=colour: b.configure(bg=c,fg=BG))
            btn.bind("<Leave>", lambda e,b=btn,c=colour,f=is_full:
                     b.configure(bg=c if f else BG2, fg=BG if f else c))

    def _build_tabs(self):
        style = ttk.Style()
        style.theme_use("default")
        style.configure("Main.TNotebook",     background=BG,  borderwidth=0)
        style.configure("Main.TNotebook.Tab", background=BG2, foreground=MUTED,
                        font=("Courier",10,"bold"), padding=[18,8], borderwidth=0)
        style.map("Main.TNotebook.Tab",
                  background=[("selected", BG3)],
                  foreground=[("selected", TEAL)])

        nb = ttk.Notebook(self, style="Main.TNotebook")
        nb.pack(fill="both", expand=True, padx=0)

        # ── Tab 1: Terminal ───────────────────────────────────────────────────
        term_frame = tk.Frame(nb, bg=BG)
        nb.add(term_frame, text="  TERMINAL  ")

        pills_bar = tk.Frame(term_frame, bg=BG2)
        pills_bar.pack(fill="x")
        tk.Label(pills_bar, text="  OUTPUT", bg=BG2, fg=MUTED,
                 font=("Courier",9,"bold")).pack(side="left",padx=12,pady=6)
        self.pill_vars = {}
        for sev, col in [("CRITICAL",RED),("HIGH",AMBER),("MEDIUM",TEAL),("LOW",GREEN)]:
            v = tk.StringVar(value=f"  {sev}: 0  ")
            tk.Label(pills_bar, textvariable=v, bg=BG2, fg=col,
                     font=("Courier",9,"bold")).pack(side="right",padx=6)
            self.pill_vars[sev] = v
        tk.Frame(term_frame, bg=BORDER, height=1).pack(fill="x")

        self.output = tk.Text(term_frame, bg=BG, fg=TEXT,
            font=("Courier",11), relief="flat", bd=0,
            state="disabled", wrap="word",
            insertbackground=TEAL, selectbackground=BORDER,
            padx=16, pady=12, spacing1=1, spacing3=2)
        self.output.pack(fill="both", expand=True)

        sb = tk.Scrollbar(term_frame, command=self.output.yview, bg=BG2,
                          troughcolor=BG3, relief="flat", bd=0, width=10)
        sb.pack(side="right", fill="y")
        self.output.configure(yscrollcommand=sb.set)

        for tag, colour in TAGS.items():
            self.output.tag_configure(tag, foreground=colour)
        self.output.tag_configure("HEADER", foreground=WHITE, font=("Courier",11,"bold"))
        self.output.tag_configure("CMD",    foreground=TEAL,  font=("Courier",11,"bold"))

        self._alert_counts = {"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0}

        # ── Tab 2: Reports ────────────────────────────────────────────────────
        self.report_viewer = ReportViewer(nb)
        nb.add(self.report_viewer, text="  REPORTS  ")

        self.nb_main = nb

    def _build_statusbar(self):
        bar = tk.Frame(self, bg=BG2, height=28)
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)
        tk.Frame(bar, bg=BORDER, height=1).pack(fill="x")
        self.status_bar_lbl = tk.Label(
            bar, text=f"  Host: {socket.gethostname()}   |   Ready",
            bg=BG2, fg=MUTED, font=("Courier",9), anchor="w")
        self.status_bar_lbl.pack(side="left", fill="x", expand=True, padx=6, pady=4)
        tk.Label(bar, text="Kali Linux  ·  python3  ·  nmap  ·  psutil  ",
                 bg=BG2, fg=MUTED, font=("Courier",9)).pack(side="right",padx=6)

    # ── Button handlers ───────────────────────────────────────────────────────
    def _check_modules(self):
        if not MODULES_OK:
            self._write(f"[ERROR] Could not import lab modules:\n  {IMPORT_ERROR}", "CRITICAL")
            return False
        return True

    def _btn_network(self):
        if not self._check_modules(): return
        self._run_in_thread(self._wrapped, _run_network,
                            self.target_var.get(), self.ports_var.get())

    def _btn_process(self):
        if not self._check_modules(): return
        self._run_in_thread(self._wrapped, _run_processes)

    def _btn_logs(self):
        if not self._check_modules(): return
        self._run_in_thread(self._wrapped, _run_logs, self.log_var.get())

    def _btn_alert(self):
        if not self._check_modules(): return
        def _demo():
            _run_alert([build_alert("demo","MEDIUM","alert_system",{},"Dashboard test")])
        self._run_in_thread(self._wrapped, _demo)

    def _btn_full(self):
        if not self._check_modules(): return
        self._run_in_thread(self._wrapped, _run_full,
                            self.target_var.get(),
                            self.ports_var.get(),
                            self.log_var.get())

    def _wrapped(self, fn, *args):
        fn(*args)
        # Auto-refresh reports after any scan
        self.after(0, self.report_viewer.refresh)

    def _run_in_thread(self, fn, *args):
        if self._running:
            messagebox.showwarning("Busy","A scan is already running.")
            return
        self._running = True
        self._set_status("RUNNING", AMBER)
        t = threading.Thread(target=self._thread_wrapper,
                             args=(fn,*args), daemon=True)
        t.start()

    def _thread_wrapper(self, fn, *args):
        try:
            fn(*args)
        except Exception as e:
            qput(f"\n[UNHANDLED ERROR]  {e}", "CRITICAL")
        finally:
            self._running = False
            qput(f"\n  Finished at {datetime.datetime.now().strftime('%H:%M:%S')}\n","DIM")
            self.after(0, lambda: self._set_status("READY", GREEN))

    def _write(self, msg, tag="INFO"):
        self.output.configure(state="normal")
        self.output.insert("end", msg+"\n", tag)
        self.output.see("end")
        self.output.configure(state="disabled")
        for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
            if sev in tag:
                self._alert_counts[sev] += 1
                self.pill_vars[sev].set(f"  {sev}: {self._alert_counts[sev]}  ")

    def _clear_output(self):
        self.output.configure(state="normal")
        self.output.delete("1.0","end")
        self.output.configure(state="disabled")
        self._alert_counts = {"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0}
        for s in self._alert_counts:
            self.pill_vars[s].set(f"  {s}: 0  ")

    def _poll_queue(self):
        try:
            while True:
                msg, tag = output_queue.get_nowait()
                self._write(msg, tag)
                self.status_bar_lbl.configure(text=f"  {msg.strip()[:90]}")
        except queue.Empty:
            pass
        self.after(50, self._poll_queue)

    def _start_clock(self):
        def tick():
            self.clock_lbl.configure(
                text=datetime.datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))
            self.after(1000, tick)
        tick()

    def _set_status(self, text, colour):
        self.status_lbl.configure(text=f"● {text}", fg=colour)


if __name__ == "__main__":
    app = SOCDashboard()
    app.mainloop()