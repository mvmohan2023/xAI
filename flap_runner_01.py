#!/usr/bin/env python3
"""
Run flap_check.py every 5 seconds (no cron).
- Applies --bootstrap-dedupe/--state-floor only on the FIRST run.
- Streams flap_check.py output into {HOST}_run.log.
"""

import subprocess
import time
import signal
from datetime import datetime, timedelta, timezone
from pathlib import Path

# -----------------------------
# CONFIG
# -----------------------------
HOST = "xai-qfx5240-01"
SINCE_MINUTES = 5
TIME_BASIS = "local"   # set "utc" if device logs are UTC; "local" if device logs are local
LOG_FILE = f"{HOST}_run.log"

FLAP_CHECK = "flap_check.py"  # path if not in same dir

EMAIL_DEFAULT = "kirankl@juniper.net,mmahadevaswa@juniper.net,ssaxena@juniper.net,surajsharma@juniper.net,hqing@juniper.net,gmuthukumar@juniper.net"
EMAIL_SELECTED = "mmahadevaswa@juniper.net,gmuthukumar@juniper.net"

SELECTED_IFACES = "et-0/0/27:1"

BASE_CMD = [
    "python3",
    FLAP_CHECK,
    "--host", HOST,
    "--user", "root",
    "--password", "Embe1mpls",
    "--since-minutes", str(SINCE_MINUTES),

    "--email-only-if-events",
    "--email-html",
    "--email", EMAIL_DEFAULT,
    #"--selected-ifaces", SELECTED_IFACES,
    #"--email-selected", EMAIL_SELECTED,
    "--ignore-ifaces", "et-0/0/27:1",

    "--time-basis", TIME_BASIS,
    # NOTE: --bootstrap-dedupe and --state-floor are added only on FIRST run
]

INTERVAL_SECONDS = 300  # <-- run every 5 seconds
# -----------------------------

running = True

def _ts():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def log(msg: str):
    with open(LOG_FILE, "a") as f:
        f.write(f"[{_ts()}] {msg}\n")

def handle_signal(signum, frame):
    global running
    running = False
    log(f"Signal {signum} received; stopping after current iteration...")

signal.signal(signal.SIGTERM, handle_signal)
signal.signal(signal.SIGINT, handle_signal)

def compute_state_floor():
    if TIME_BASIS == "utc":
        floor = (datetime.now(timezone.utc) - timedelta(minutes=SINCE_MINUTES)).replace(microsecond=0)
    else:
        floor = (datetime.now() - timedelta(minutes=SINCE_MINUTES)).replace(microsecond=0)
    return floor.strftime("%Y-%m-%d %H:%M:%S")

def build_cmd(first_run: bool):
    cmd = list(BASE_CMD)
    if first_run:
        cmd += ["--bootstrap-dedupe", "--state-floor", compute_state_floor()]
    return cmd

def main():
    log(f"Flap runner started (interval={INTERVAL_SECONDS}s, time-basis={TIME_BASIS})")
    first_run = True

    while running:
        start = datetime.now()
        cmd = build_cmd(first_run)
        first_run = False

        log("Running: " + " ".join(cmd))
        try:
            with open(LOG_FILE, "a") as f:
                proc = subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT)
                code = proc.wait()
            log(f"flap_check.py exit={code}")
        except Exception as e:
            log(f"ERROR running flap_check.py: {e}")

        elapsed = (datetime.now() - start).total_seconds()
        sleep_for = max(0, INTERVAL_SECONDS - elapsed)
        log(f"Sleeping {sleep_for:.1f}s")
        time.sleep(sleep_for)

    log("Flap runner stopped")

if __name__ == "__main__":
    main()

