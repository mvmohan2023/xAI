#!/usr/bin/env python3
"""
flap_check.py

Detects:
  A) Actual interface flaps from:
       show interfaces extensive | match "Physical interface:|Last flapped"
  B) Micro / transient flaps from evo-pfemand linkscan logs via journalctl:
       journalctl --since "<N minutes ago>" --no-pager [--utc] | grep -F "link state"
     Examples:
       Feb 04 10:17:13 HOST ... link state is down for port: 9
       Feb 04 10:17:13 HOST ... link state is up   for port: 9

Micro/transient flap heuristic (per ASIC/PFE port per second):
  - Mixed:    at least one "down" AND at least one "up" in the same second  -> transient flap
  - Up-only:  at least two "up" events in the same second (even if no down) -> transient flap

Enhancements kept (v4):
- De-dup across runs (state file)
- First-run bootstrap de-dup: --bootstrap-dedupe [--state-floor "<YYYY-MM-DD HH:MM:SS>"]
- Optic/Cable type and LLDP "OtherEnd" (Server/Device/Unknown)
- Ignore front-panel ports and/or ASIC ports
- Ignore exact interface names
- Conditional email routing (--email-selected when only selected-ifaces flap)
- Rich subject line with server-flap age, counts, and cable summaries
- Time basis control: --time-basis {utc,local}

Usage example:
  python3 flap_check.py \
    --host xai-qfx5240-02 --user root --password Embe1mpls \
    --since-minutes 5 --time-basis local \
    --bootstrap-dedupe --state-floor "2026-02-04 09:00:00" \
    --email "ops@example.com" --email-html
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, Set

import paramiko

# -----------------------------
# Regex
# -----------------------------
TERSE_LINE_RE = re.compile(r"^(?P<iface>\S+)\s+(?P<admin>\S+)\s+(?P<link>\S+)\s*$")

PHY_LINE_RE  = re.compile(r"^\s*Physical interface:\s*(.+)$")
FLAP_LINE_RE = re.compile(r"^\s*Last flapped\s*:\s*(.+)$")
AGO_RE       = re.compile(r"\((?P<ago>[^)]+)\s+ago\)\s*$")

# show pfe port-info parsing
# et-0/0/45               250        5      1     d3c9
PFE_MAP_RE = re.compile(
    r"^(?P<iface>\S+)\s+(?P<asic>\d+)\s+(?P<pipe>\d+)\s+(?P<itm>\d+)\s+(?P<pname>\S+)\s*$"
)

# PIC parsing (optic/cable type + vendor/part)
PIC_VENDOR_RE = re.compile(
    r"^\s*(?P<port>\d+)\s+"
    r"(?P<cable>.+?)\s+"
    r"(?P<fiber>n/a|SM|MM)\s+"
    r"(?P<vendor>\S+)\s+"
    r"(?P<part>\S+)\s+"
)

# Journalctl syslog-style link state line (matches BOTH up and down):
# Feb 04 10:17:13 HOST ... link state is down for port: 9
# Feb 04 10:17:13 HOST ... link state is up   for port: 9
J_LINKSTATE_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2}).*?"
    r"link state is\s+(?P<state>up|down)\s+for port:\s*(?P<port>\d+)\b",
    re.IGNORECASE
)

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12
}

# -----------------------------
# Data types
# -----------------------------
@dataclass
class FlapInfo:
    iface: str
    raw: str
    ago_seconds: Optional[int]  # None = Never

@dataclass
class MicroFlapEvent:
    ts: dt.datetime          # naive dt; in UTC if time_basis=utc, else local
    asic_port: int
    iface: Optional[str]
    optic: str
    count_in_second: int     # total events in that second (up+down)
    is_iface_up_now: Optional[bool]
    note: str = ""

# -----------------------------
# SSH wrapper
# -----------------------------
class JunosSSH:
    def __init__(
        self,
        host: str,
        user: str,
        password: Optional[str],
        keyfile: Optional[str],
        timeout: int = 30,
        port: int = 22,
    ) -> None:
        self.host = host
        self.user = user
        self.password = password
        self.keyfile = keyfile
        self.timeout = timeout
        self.port = port
        self.client: Optional[paramiko.SSHClient] = None

    def connect(self) -> None:
        if self.client:
            return
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        kwargs = dict(
            hostname=self.host,
            port=self.port,
            username=self.user,
            timeout=self.timeout,
            banner_timeout=self.timeout,
            auth_timeout=self.timeout,
            look_for_keys=False,
            allow_agent=False,
        )
        if self.keyfile:
            kwargs["key_filename"] = self.keyfile
        if self.password:
            kwargs["password"] = self.password
        c.connect(**kwargs)
        self.client = c

    def close(self) -> None:
        if self.client:
            try:
                self.client.close()
            finally:
                self.client = None

    def run_shell(self, cmd: str, timeout: int = 60) -> Tuple[int, str, str]:
        self.connect()
        assert self.client is not None
        stdin, stdout, stderr = self.client.exec_command(cmd, get_pty=True, timeout=timeout)
        out = stdout.read().decode(errors="replace")
        err = stderr.read().decode(errors="replace")
        rc = stdout.channel.recv_exit_status()
        return rc, out, err

    def run_cli(self, cmd: str, timeout: int = 60) -> str:
        cli_cmd = f"set cli screen-length 0; {cmd}"
        full = f"cli -c '{cli_cmd}'"
        rc, out, err = self.run_shell(full, timeout=timeout)
        if err.strip():
            out = out + "\n" + err
        return out

# -----------------------------
# State (de-dup micro flaps)
# -----------------------------
def load_state(path: str) -> Dict[str, object]:
    try:
        with open(path, "r") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}
    except Exception:
        return {}

def save_state(path: str, state: Dict[str, object]) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2, sort_keys=True)
    os.replace(tmp, path)

def iso_to_dt(s: str) -> Optional[dt.datetime]:
    try:
        return dt.datetime.fromisoformat(s)
    except Exception:
        return None

def dt_to_iso(t: dt.datetime) -> str:
    return t.replace(microsecond=0).isoformat(sep=" ")

# -----------------------------
# Helpers
# -----------------------------
def normalize_iface(s: str) -> str:
    return s.strip().split()[0].rstrip(",")

def ago_to_seconds(ago_str: str) -> int:
    s = ago_str.strip()
    weeks = 0
    days  = 0
    m = re.search(r"(?P<w>\d+)\s*w", s)
    if m:
        weeks = int(m.group("w"))
        s = re.sub(r"\d+\s*w\s*", "", s).strip()
    m = re.search(r"(?P<d>\d+)\s*d", s)
    if m:
        days = int(m.group("d"))
        s = re.sub(r"\d+\s*d\s*", "", s).strip()
    parts = s.split(":")
    if len(parts) == 3:
        hh, mm, ss = map(int, parts)
    elif len(parts) == 2:
        hh, mm = map(int, parts); ss = 0
    else:
        return 10**15
    return weeks * 7 * 86400 + days * 86400 + hh * 3600 + mm * 60 + ss

def format_seconds(sec: int) -> str:
    if sec >= 10**14:
        return "Unknown"
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    return f"{d}d {h:02d}:{m:02d}:{s:02d}" if d else f"{h:02d}:{m:02d}:{s:02d}"

def base_port_from_iface(iface: str) -> Optional[int]:
    m = re.match(r"^et-\d+/\d+/(?P<p>\d+)(?::\d+)?$", iface)
    return int(m.group("p")) if m else None

def parse_csv_ifaces(spec: Optional[str]) -> Set[str]:
    if not spec:
        return set()
    out: Set[str] = set()
    for tok in re.split(r"[,\s]+", spec.strip()):
        if tok:
            out.add(tok)
    return out

def parse_ignore_port_tokens(spec: Optional[str]) -> Set[int]:
    """
    Accept tokens like:
      - '27'            → {27}
      - '25-32'         → {25..32}
      - '27:1'          → {27}
      - 'et-0/0/27:1'   → {27}
      - mixed lists: '25-26, 27:1 et-0/0/28:0'
    """
    if not spec:
        return set()

    ports: Set[int] = set()
    for tok in re.split(r"[,\s]+", spec.strip()):
        if not tok:
            continue
        m = re.match(r"^(\d+)\s*-\s*(\d+)$", tok)
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            if a <= b:
                ports.update(range(a, b + 1))
            else:
                ports.update(range(b, a + 1))
            continue
        if tok.startswith("et-"):
            bp = base_port_from_iface(tok)
            if bp is not None:
                ports.add(bp)
            continue
        m = re.match(r"^(\d+)(?::\d+)?$", tok)
        if m:
            ports.add(int(m.group(1)))
            continue
    return ports

def human_seconds_short(sec: Optional[int]) -> str:
    if sec is None:
        return "0 seconds"
    if sec < 60:
        return f"{sec} seconds"
    return format_seconds(sec)

def summarize_cables_for_ifaces(ifaces: List[str], optic_map: Dict[int, str]) -> str:
    from collections import Counter
    vendor_cnt = Counter()
    tag_cnt = Counter()
    for iface in ifaces:
        bp = base_port_from_iface(iface)
        desc = optic_map.get(bp or -1, "")
        parts = [p.strip() for p in desc.split(" / ")]
        vendor = parts[2] if len(parts) >= 3 else "UNKNOWN"
        if vendor:
            vendor_cnt[vendor] += 1
        if "VR8" in desc.upper():
            tag_cnt["VR8"] += 1
    chunks = []
    for vendor, n in vendor_cnt.most_common():
        chunks.append(f"{vendor}:{n}")
    for tag, n in tag_cnt.most_common():
        chunks.append(f"{tag}:{n}")
    return " ".join(chunks) if chunks else "UNKNOWN"

# -----------------------------
# Parsing functions
# -----------------------------
def build_interfaces_from_terse(terse_text: str) -> Dict[str, Tuple[str, str]]:
    out: Dict[str, Tuple[str, str]] = {}
    for line in terse_text.splitlines():
        line = line.strip()
        if not line or line.startswith("Interface"):
            continue
        m = TERSE_LINE_RE.match(line)
        if not m:
            continue
        iface = m.group("iface")
        admin = m.group("admin").lower()
        link  = m.group("link").lower()
        if "." in iface:
            continue
        if not iface.startswith("et-0/"):
            continue
        out[iface] = (admin, link)
    return out

def parse_flaps(ext_text: str, interface_set: set) -> Dict[str, FlapInfo]:
    current_iface: Optional[str] = None
    results: Dict[str, FlapInfo] = {}
    for line in ext_text.splitlines():
        m = PHY_LINE_RE.match(line)
        if m:
            current_iface = normalize_iface(m.group(1))
            continue
        m = FLAP_LINE_RE.match(line)
        if m and current_iface:
            # Keep original gating, but allow base iface if any lane exists
            if current_iface not in interface_set:
                if not any(k.startswith(current_iface + ":") for k in interface_set):
                    continue

            rhs = m.group(1).strip()
            if rhs.lower().startswith("never"):
                results[current_iface] = FlapInfo(current_iface, rhs, None)
                continue
            m2 = AGO_RE.search(rhs)
            if m2:
                sec = ago_to_seconds(m2.group("ago"))
                results[current_iface] = FlapInfo(current_iface, rhs, sec)
            else:
                results[current_iface] = FlapInfo(current_iface, rhs, 10**15)
    return results

def parse_pfe_port_info(pfe_text: str) -> Tuple[Dict[int, str], Dict[str, int]]:
    a2i: Dict[int, str] = {}
    i2a: Dict[str, int] = {}
    for line in pfe_text.splitlines():
        line = line.strip()
        if not line or line.startswith("Interface") or line.startswith("---") or "Physical Interfaces" in line:
            continue
        m = PFE_MAP_RE.match(line)
        if not m:
            continue
        iface = m.group("iface")
        asic  = int(m.group("asic"))
        a2i[asic] = iface
        i2a[iface] = asic
    return a2i, i2a

def parse_pic_optics(pic_text: str) -> Dict[int, str]:
    port_to_desc: Dict[int, str] = {}
    for line in pic_text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.lower().startswith(("pic", "port", "fpc", "slot")):
            continue
        if set(line) <= {"-", " "}:
            continue
        m = PIC_VENDOR_RE.match(line)
        if not m:
            continue
        port   = int(m.group("port"))
        cable  = " ".join(m.group("cable").split())
        fiber  = m.group("fiber")
        vendor = m.group("vendor")
        part   = m.group("part")
        port_to_desc[port] = f"{cable} / {fiber} / {vendor} / {part}"
    return port_to_desc

def parse_linkstate_events(
    jtxt: str,
    window_start: dt.datetime,
    time_basis: str,
) -> List[Tuple[dt.datetime, int, str]]:
    """
    Returns list of (timestamp(second), asic_port, state['up'|'down'])
    Parses syslog-style month/day/time journal lines.
    """
    events: List[Tuple[dt.datetime, int, str]] = []

    now = (dt.datetime.utcnow() if time_basis == "utc" else dt.datetime.now()).replace(microsecond=0)
    assume_year = now.year

    for line in jtxt.splitlines():
        line = line.strip()
        if not line:
            continue
        m = J_LINKSTATE_RE.search(line)
        if not m:
            continue

        mon_s = m.group("mon")
        mon = MONTHS.get(mon_s)
        if not mon:
            continue
        day = int(m.group("day"))
        hh, mm, ss = map(int, m.group("hms").split(":"))
        ts = dt.datetime(assume_year, mon, day, hh, mm, ss).replace(microsecond=0)

        # year-boundary safety
        if ts > now + dt.timedelta(days=1):
            ts = ts.replace(year=assume_year - 1)

        if ts < window_start:
            continue

        asic_port = int(m.group("port"))
        state = m.group("state").lower()
        events.append((ts, asic_port, state))

    return events

# -----------------------------
# LLDP parsing / OtherEnd classification
# -----------------------------
def build_lldp_index(lldp_text: str) -> Dict[str, str]:
    idx: Dict[str, str] = {}
    for line in lldp_text.splitlines():
        s = line.strip()
        if not s:
            continue
        m = re.search(r"(et-\d+/\d+/\d+(?::\d+)?)", s)
        if m:
            iface = m.group(1)
            idx[iface] = (idx.get(iface, "") + " " + s).strip()
    return idx

def classify_other_end(iface: str, lldp_idx: Dict[str, str]) -> str:
    blob = lldp_idx.get(iface, "")
    low = blob.lower()
    if not blob:
        return "Unknown"
    if "srv" in low or "localhost" in low:
        return "Server End"
    if "et-" in low:
        return "Device End"
    return "Unknown"

# -----------------------------
# Report
# -----------------------------
def build_report_text(
    host: str,
    since_minutes: int,
    actual_flaps: List[FlapInfo],
    micro_events: List[MicroFlapEvent],
    optic_map: Dict[int, str],
    iface_adminlink: Dict[str, Tuple[str, str]],
    lldp_idx: Dict[str, str],
    ignore_ports: Optional[List[int]] = None,
    ignore_asic_ports: Optional[List[int]] = None,
    selected_ifaces: Optional[Set[str]] = None,
    only_selected_flag: Optional[bool] = None,
) -> str:
    lines: List[str] = []
    lines.append("Link Flap Report (Actual + Micro-Flap)")
    lines.append("")
    lines.append(f"Device: {host}")
    lines.append(f"Window: last {since_minutes} minutes")
    if selected_ifaces:
        lines.append(f"Selected-ifaces focus: {sorted(selected_ifaces)}")
    if only_selected_flag is not None:
        lines.append(f"Notification route: {'email-selected (only selected ifaces flapped)' if only_selected_flag else 'email (mixed or non-selected flaps)'}")
    if ignore_ports:
        lines.append(f"Ignoring base ports: {ignore_ports}")
    if ignore_asic_ports:
        lines.append(f"Ignoring ASIC ports (micro only): {ignore_asic_ports}")
    lines.append("")

    # A) Actual
    lines.append("A) Actual flaps (from 'Last flapped') within window")
    if not actual_flaps:
        lines.append("  None")
    else:
        lines.append(
            f"{'Interface':<22} {'OtherEnd':<11} {'Admin/Link':<10} "
            f"{'Optic/Cable (type/vendor/part)':<55} {'Ago':>12}  {'Last flapped (raw)'}"
        )
        lines.append("-" * 160)
        for fi in actual_flaps:
            admin, link = iface_adminlink.get(fi.iface, ("?", "?"))
            adminlink = f"{admin}/{link}"
            port = base_port_from_iface(fi.iface)
            optic_desc = optic_map.get(port, "UNKNOWN") if port is not None else "UNKNOWN"
            if len(optic_desc) > 55:
                optic_desc = optic_desc[:52] + "..."
            other_end = classify_other_end(fi.iface, lldp_idx)
            ago_disp = "Never" if fi.ago_seconds is None else format_seconds(fi.ago_seconds)
            lines.append(f"{fi.iface:<22} {other_end:<11} {adminlink:<10} {optic_desc:<55} {ago_disp:>12}  {fi.raw}")
    lines.append("")

    # B) Micro
    lines.append("B) Micro/transient flaps (journalctl): mixed(up+down) same second OR burst(up-only) same second")
    if not micro_events:
        lines.append("  None")
    else:
        lines.append(
            f"{'Time':<19} {'ASIC':>5} {'Interface':<22} {'OtherEnd':<11} {'Optic/Cable':<40} "
            f"{'Now Up?':<8} {'Count':>5}  {'Note'}"
        )
        lines.append("-" * 140)
        for ev in micro_events:
            tstr = ev.ts.strftime("%Y-%m-%d %H:%M:%S")
            iface = ev.iface or "UNKNOWN"
            optic = ev.optic or "UNKNOWN"
            if len(optic) > 40:
                optic = optic[:37] + "..."
            up = "Yes" if ev.is_iface_up_now else ("No" if ev.is_iface_up_now is False else "?")
            other_end = classify_other_end(iface, lldp_idx) if ev.iface else "Unknown"
            lines.append(f"{tstr:<19} {ev.asic_port:>5} {iface:<22} {other_end:<11} {optic:<40} {up:<8} {ev.count_in_second:>5}  {ev.note}")
    lines.append("")
    return "\n".join(lines)

def build_report_html(text: str) -> str:
    esc = text.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
    return f"""<html><body>
<pre style="font-family: Menlo, Consolas, 'Courier New', monospace; font-size: 12px; line-height: 1.25; white-space: pre;">{esc}</pre>
</body></html>"""

def send_email_html(subject: str, html_body: str, to_addrs: str, from_addr: str = "noreply@localhost") -> None:
    sendmail_path = "/usr/sbin/sendmail"
    msg = [
        f"From: {from_addr}",
        f"To: {to_addrs}",
        f"Subject: {subject}",
        "MIME-Version: 1.0",
        'Content-Type: text/html; charset="UTF-8"',
        "",
        html_body,
    ]
    p = subprocess.Popen([sendmail_path, "-t", "-oi"], stdin=subprocess.PIPE, text=True)
    p.communicate("\n".join(msg))

def send_email_plain(subject: str, body: str, to_addrs: str) -> None:
    p = subprocess.Popen(["/bin/mail", "-s", subject, to_addrs], stdin=subprocess.PIPE, text=True)
    p.communicate(body)

# -----------------------------
# Journal helper
# -----------------------------
def build_journal_cmd(since_minutes: int, time_basis: str) -> str:
    rel = f"{since_minutes} minutes ago"
    base = f'journalctl --since "{rel}" --no-pager'
    if time_basis == "utc":
        base += " --utc"
    # MUST match both up & down lines
    return f'{base} | grep -F "link state" || true'

# -----------------------------
# Main
# -----------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="Juniper flap checker (actual + micro) with conditional email & UTC/local modes.")
    ap.add_argument("--host", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", default=None)
    ap.add_argument("--keyfile", default=None)
    ap.add_argument("--port", type=int, default=22)
    ap.add_argument("--timeout", type=int, default=40)

    ap.add_argument("--since-minutes", type=int, default=5, help="Window for both actual + micro detection.")
    ap.add_argument("--limit", type=int, default=None, help="Limit number of items in each section (best-effort).")

    ap.add_argument("--state-file", default=None, help="Local JSON state file (default: ./flap_check_state_<host>.json)")

    ap.add_argument("--ignore-ports", default=None, help="Ignore base front-panel ports (supports '27', '25-32', '27:1', 'et-0/0/27:1').")
    ap.add_argument("--ignore-asic-ports", default=None, help="ASIC ports to ignore for microflaps, e.g. 250-260")
    ap.add_argument("--ignore-ifaces", default=None, help="Exact interface names to ignore (e.g., 'et-0/0/27:1 et-0/0/28:0').")

    ap.add_argument("--email", default=None, help="default recipients (comma/space separated)")
    ap.add_argument("--email-selected", default=None, help="recipients if ONLY selected-ifaces flap")
    ap.add_argument("--subject", default=None)
    ap.add_argument("--email-only-if-events", action="store_true", help="Send email only if actual or micro events exist.")
    ap.add_argument("--email-html", action="store_true")
    ap.add_argument("--from-addr", default="noreply@localhost")

    ap.add_argument("--selected-ifaces", default=None, help="Comma/space-separated physical ifaces treated as 'selected' (e.g., et-0/0/1,et-0/0/2)")

    ap.add_argument(
        "--time-basis",
        choices=["utc", "local"],
        default="local",
        dest="time_basis",
        help="Interpret journal timestamps as UTC (device logs are UTC) or local (device logs are local).",
    )
    ap.add_argument(
        "--bootstrap-dedupe",
        action="store_true",
        help="On first run (no state), pre-set last-reported second to --state-floor (or now - since-minutes) to avoid old microflaps."
    )
    ap.add_argument(
        "--state-floor",
        default=None,
        help='Floor timestamp "YYYY-MM-DD HH:MM:SS" for bootstrap de-dupe. If not provided, uses NOW minus --since-minutes (in selected time-basis).'
    )

    args = ap.parse_args()

    # --- parse ignore sets & selected set ---
    ignore_ports      = parse_ignore_port_tokens(args.ignore_ports)
    ignore_asic_ports = set(int(p) for p in re.findall(r"\d+", args.ignore_asic_ports or "")) if args.ignore_asic_ports else set()
    selected_ifaces   = parse_csv_ifaces(args.selected_ifaces)
    ignore_ifaces     = parse_csv_ifaces(args.ignore_ifaces)

    def is_ignored_iface(iface: Optional[str]) -> bool:
        if not iface:
            return False
        if iface in ignore_ifaces:
            return True
        bp = base_port_from_iface(iface)
        return (bp is not None and bp in ignore_ports)

    # --- state file ---
    state_file = args.state_file or f"./flap_check_state_{args.host}.json"
    state = load_state(state_file)
    micro_last: Dict[str, str] = state.get("micro_last_reported", {}) if isinstance(state.get("micro_last_reported"), dict) else {}

    # --- bootstrap de-dupe on first run ---
    if args.bootstrap_dedupe and not micro_last:
        if args.state_floor:
            floor_dt = iso_to_dt(args.state_floor)
        else:
            if args.time_basis == "utc":
                floor_dt = (dt.datetime.utcnow() - dt.timedelta(minutes=args.since_minutes)).replace(microsecond=0)
            else:
                floor_dt = (dt.datetime.now() - dt.timedelta(minutes=args.since_minutes)).replace(microsecond=0)
        floor_s = dt_to_iso(floor_dt or (dt.datetime.utcnow() if args.time_basis=="utc" else dt.datetime.now()))
        state["bootstrap_floor"] = floor_s

    ssh = JunosSSH(args.host, args.user, args.password, args.keyfile, timeout=args.timeout, port=args.port)

    try:
        # Interface state
        terse_out = ssh.run_cli("show interfaces terse | no-more", timeout=args.timeout)
        iface_adminlink = build_interfaces_from_terse(terse_out)
        iface_set = set(iface_adminlink.keys())

        # ASIC mapping
        pfe_out = ssh.run_cli("show pfe port-info | no-more", timeout=args.timeout)
        asic_to_iface, _ = parse_pfe_port_info(pfe_out)

        # Optics map
        pic_out = ssh.run_cli("show chassis pic fpc-slot 0 pic-slot 0 | no-more", timeout=args.timeout)
        optic_map = parse_pic_optics(pic_out)

        # LLDP neighbors (for OtherEnd)
        lldp_out = ssh.run_cli("show lldp neighbors | no-more", timeout=args.timeout)
        lldp_idx = build_lldp_index(lldp_out)

        # Actual flaps
        flap_out = ssh.run_cli('show interfaces extensive | no-more | match "Physical interface:|Last flapped"', timeout=args.timeout)
        flaps_all = list(parse_flaps(flap_out, iface_set).values())

        threshold = args.since_minutes * 60
        actual_flaps: List[FlapInfo] = []
        for f in flaps_all:
            if f.ago_seconds is None:
                continue
            if f.ago_seconds <= threshold:
                if is_ignored_iface(f.iface):
                    continue
                actual_flaps.append(f)
        actual_flaps.sort(key=lambda x: x.ago_seconds if x.ago_seconds is not None else 10**18)
        if args.limit:
            actual_flaps = actual_flaps[:args.limit]

        # -----------------------------
        # Micro/transient flaps (journal): use BOTH up and down
        # -----------------------------
        jcmd = build_journal_cmd(args.since_minutes, args.time_basis)
        _, jout, _ = ssh.run_shell(jcmd, timeout=args.timeout)

        # Window start in selected basis
        if args.time_basis == "utc":
            window_start = (dt.datetime.utcnow() - dt.timedelta(minutes=args.since_minutes)).replace(microsecond=0)
        else:
            window_start = (dt.datetime.now() - dt.timedelta(minutes=args.since_minutes)).replace(microsecond=0)

        events = parse_linkstate_events(jout, window_start=window_start, time_basis=args.time_basis)

        # Count per (second, asic_port): track up & down
        counts: Dict[Tuple[dt.datetime, int], Dict[str, int]] = {}
        for ts, asic, st in events:
            key = (ts, asic)
            if key not in counts:
                counts[key] = {"up": 0, "down": 0}
            counts[key][st] += 1

        micro_events: List[MicroFlapEvent] = []
        updated_micro_last: Dict[str, str] = dict(micro_last)
        bootstrap_floor_dt = iso_to_dt(state.get("bootstrap_floor")) if state.get("bootstrap_floor") else None

        for (ts, asic), ud in sorted(counts.items(), key=lambda x: (x[0][0], x[0][1])):
            up_cnt = ud.get("up", 0)
            down_cnt = ud.get("down", 0)

            # transient flap heuristic:
            # 1) up-only burst >=2
            # 2) both up+down present (even if only 1 each)
            transient = (up_cnt >= 2) or (up_cnt >= 1 and down_cnt >= 1)
            if not transient:
                continue

            if asic in ignore_asic_ports:
                continue

            iface = asic_to_iface.get(asic)
            if is_ignored_iface(iface):
                continue

            # de-dup by last reported second per ASIC
            asic_s = str(asic)
            last_s = micro_last.get(asic_s)
            last_dt = iso_to_dt(last_s) if last_s else None

            # Bootstrap floor: if no per-ASIC last_dt exists, don't include anything older than the floor
            if last_dt is None and bootstrap_floor_dt and ts <= bootstrap_floor_dt:
                continue

            if last_dt and ts <= last_dt:
                continue

            up_now: Optional[bool] = None
            note = f"linkstate(up={up_cnt}, down={down_cnt})"
            if down_cnt >= 1 and up_cnt >= 1:
                note += " mixed(up+down same second)"
            elif up_cnt >= 2:
                note += " burst(up-only same second)"

            if iface:
                admin, link = iface_adminlink.get(iface, ("?", "?"))
                up_now = (admin == "up" and link == "up")
                if not up_now:
                    # retain behavior: only include if iface is UP/UP now
                    note += f" ; Interface currently {admin}/{link} (skipped)"
            else:
                note += " ; No ASIC->iface mapping found"

            if iface and up_now:
                base_port = base_port_from_iface(iface)
                optic = optic_map.get(base_port, "UNKNOWN") if base_port is not None else "UNKNOWN"

                micro_events.append(
                    MicroFlapEvent(
                        ts=ts,
                        asic_port=asic,
                        iface=iface,
                        optic=optic,
                        count_in_second=(up_cnt + down_cnt),
                        is_iface_up_now=up_now,
                        note=note,
                    )
                )
                updated_micro_last[asic_s] = dt_to_iso(ts)

        if args.limit:
            micro_events = micro_events[:args.limit]

        # Save updated state
        state["micro_last_reported"] = updated_micro_last
        save_state(state_file, state)

        # Determine flapped-ifaces set (actual + micro)
        flapped_ifaces: Set[str] = set()
        flapped_ifaces.update(fi.iface for fi in actual_flaps)
        flapped_ifaces.update(ev.iface for ev in micro_events if ev.iface)
        has_events = bool(flapped_ifaces)

        # Decide email route
        use_email_selected = False
        if has_events and selected_ifaces:
            selected_flaps = flapped_ifaces.intersection(selected_ifaces)
            other_flaps    = flapped_ifaces.difference(selected_ifaces)
            if selected_flaps and not other_flaps:
                use_email_selected = True

        # Subject line summary
        events_flag = int(has_events)

        # Actual flaps summary
        actual_flap_ifaces = [fi.iface for fi in actual_flaps]
        actual_flaps_count = len(actual_flap_ifaces)
        actual_cable_summary = summarize_cables_for_ifaces(actual_flap_ifaces, optic_map)

        # "Server Flaps: <age>" — freshest among actual flaps whose OtherEnd == Server End
        server_actual_flaps = [fi for fi in actual_flaps if classify_other_end(fi.iface, lldp_idx) == "Server End"]
        server_fresh_ago = min((fi.ago_seconds for fi in server_actual_flaps if fi.ago_seconds is not None), default=None)
        server_flaps_phrase = human_seconds_short(server_fresh_ago)

        # Micro-flaps: distinct ASIC port count and cable roll-up
        micro_ports = {ev.asic_port for ev in micro_events}
        micro_port_count = len(micro_ports)
        micro_flap_ifaces = [ev.iface for ev in micro_events if ev.iface]
        micro_cable_summary = summarize_cables_for_ifaces(micro_flap_ifaces, optic_map)

        subject = (
            args.subject
            or f"[Flap Report] {args.host} (last {args.since_minutes} min) "
               f"events={events_flag}, "
               f"Server Flaps:{server_flaps_phrase} "
               f"Actual Flaps Count: {actual_flaps_count} "
               f"Cable Type: {actual_cable_summary or 'UNKNOWN'} "
               f"Micro-flaps Port Count: {micro_port_count} "
               f"Cable Type: {micro_cable_summary or 'UNKNOWN'}"
        )

        # Build body
        report_text = build_report_text(
            host=args.host,
            since_minutes=args.since_minutes,
            actual_flaps=actual_flaps,
            micro_events=micro_events,
            optic_map=optic_map,
            iface_adminlink=iface_adminlink,
            lldp_idx=lldp_idx,
            ignore_ports=sorted(ignore_ports) if ignore_ports else None,
            ignore_asic_ports=sorted(ignore_asic_ports) if ignore_asic_ports else None,
            selected_ifaces=selected_ifaces if selected_ifaces else None,
            only_selected_flag=use_email_selected if selected_ifaces else None,
        )
        print(report_text)

        # Email send (optional)
        if (args.email or args.email_selected):
            if args.email_only_if_events and not has_events:
                return 0

            recipients = None
            if use_email_selected and args.email_selected:
                recipients = args.email_selected
            else:
                recipients = args.email or args.email_selected  # fallback if only one provided

            if recipients:
                if args.email_html:
                    html = build_report_html(report_text)
                    send_email_html(subject, html, recipients, from_addr=args.from_addr)
                else:
                    send_email_plain(subject, report_text, recipients)

        return 0

    finally:
        ssh.close()

if __name__ == "__main__":
    raise SystemExit(main())

