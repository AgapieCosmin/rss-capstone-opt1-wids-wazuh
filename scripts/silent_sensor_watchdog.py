#!/usr/bin/env python3
"""Stretch Goal 2: Detects a silent WIDS sensor when heartbeats stop arriving.
Monitors the watched log file for the latest event=heartbeat from the target
sensor and emits event=sensor_offline once the timeout expires.
"""
import argparse
import re
import time
from datetime import datetime


def latest_heartbeat_time(log_path, sensor):
    """Return mtime of the last heartbeat line seen during this run, or None."""
    pattern = re.compile(rf"\b{re.escape(sensor)}\b.*WIDS_CAP:.*\bevent=heartbeat\b")
    last_line = None
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if pattern.search(line):
                    last_line = line.strip()
    except OSError:
        return None
    return last_line


def main():
    p = argparse.ArgumentParser(description="WIDS silent-sensor heartbeat watchdog")
    p.add_argument("--log", default="/var/log/wids-capstone.log")
    p.add_argument("--sensor", default="widsensor-frunzaverde")
    p.add_argument("--timeout", type=int, default=15, help="Silence threshold in seconds")
    p.add_argument("--max-wait", type=int, default=60, help="Max runtime in seconds")
    args = p.parse_args()

    print(f"[WATCHDOG] Monitoring {args.sensor} in {args.log} (timeout={args.timeout}s)", flush=True)
    last_seen_line = latest_heartbeat_time(args.log, args.sensor)
    last_hb_ts = time.monotonic()
    start_ts = last_hb_ts

    while (time.monotonic() - start_ts) < args.max_wait:
        time.sleep(1)
        cur_line = latest_heartbeat_time(args.log, args.sensor)
        now = time.monotonic()
        if cur_line and cur_line != last_seen_line:
            last_seen_line = cur_line
            last_hb_ts = now
            print(f"[WATCHDOG] Heartbeat received at t+{now - start_ts:.1f}s -> timer reset", flush=True)
            continue

        elapsed = now - last_hb_ts
        if elapsed >= args.timeout:
            ts = datetime.now().strftime("%b %e %H:%M:%S")
            offline_line = (
                f"{ts} {args.sensor} WIDS_CAP: event=sensor_offline "
                f"bssid=none ssid=none channel=none count=0 sec=none "
                f"srcmac=none status=heartbeat_timeout_{int(elapsed)}s\n"
            )
            with open(args.log, "a", encoding="utf-8") as fh:
                fh.write(offline_line)
            print(f"[WATCHDOG] SILENCE DETECTED ({elapsed:.1f}s without heartbeat) -> emitted sensor_offline", flush=True)
            print(f"[WATCHDOG] Line written: {offline_line.strip()}", flush=True)
            return

    print("[WATCHDOG] Max wait reached without silence timeout.", flush=True)


if __name__ == "__main__":
    main()
