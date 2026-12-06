#!/usr/bin/env python3
"""Run one scripted agent session through Perimeter and log how its level moved.

Polls the Perimeter admin API (default 127.0.0.1:7712) while the child command
runs, and records the (request count, level, risk) it observes. The child is
terminated after --max-seconds or shortly after it reaches level 3, so a
tarpitted crawler does not burn the whole budget.

These are SIMULATED sessions, not real people.

Usage:
  python3 run_session.py --name seq-fast-r1 --style seq-fast --admin 127.0.0.1:7712 \\
      --max-seconds 160 --stop-after-level3 4 -- \\
      python3 http_crawlers.py --mode seq-fast --run-tag r1
"""
import argparse
import json
import os
import signal
import subprocess
import sys
import time
import urllib.request

ADMIN = "http://127.0.0.1:7712"


def sessions(admin):
    try:
        with urllib.request.urlopen(f"http://{admin}/sessions", timeout=2) as r:
            return json.load(r).get("sessions", [])
    except Exception:
        return []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True)
    ap.add_argument("--style", required=True)
    ap.add_argument("--admin", default="127.0.0.1:7712")
    ap.add_argument("--out-dir", default="data/runs")
    ap.add_argument("--max-seconds", type=float, default=170)
    ap.add_argument("--stop-after-level3", type=int, default=4,
                    help="after first seeing level 3, stop when N more requests have landed (0 = never)")
    ap.add_argument("--expect-ua", default="")
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    cmd = args.cmd[1:] if args.cmd and args.cmd[0] == "--" else args.cmd
    if not cmd:
        raise SystemExit("no child command")

    base_ids = {s["id"] for s in sessions(args.admin)}
    start = time.monotonic()
    log = []
    proc = subprocess.Popen(cmd, start_new_session=True)
    session_id = None
    level3_at = None
    stop_reason = "child-exit"
    try:
        while True:
            now = time.monotonic() - start
            alive = proc.poll() is None
            rows = sessions(args.admin)
            cand = []
            for s in rows:
                if s["id"] in base_ids:
                    continue
                if args.expect_ua and not s.get("ua", "").startswith(args.expect_ua):
                    continue
                cand.append(s)
            # newest first from the admin API
            s = cand[0] if cand else None
            if s:
                if session_id is None:
                    session_id = s["id"]
                elif s["id"] != session_id:
                    s = next((x for x in cand if x["id"] == session_id), None)
            if s:
                last = log[-1] if log else None
                key = (s["requests"], s["level"])
                if not last or last["key"] != key:
                    log.append({
                        "key": key,
                        "t": round(now, 2),
                        "session": s["id"],
                        "requests": s["requests"],
                        "level": s["level"],
                        "risk": round(s["risk"], 4),
                        "first_seen": s["first_seen"],
                        "ua": s.get("ua", ""),
                    })
                if s["level"] >= 3 and level3_at is None:
                    level3_at = s["requests"]
                if (
                    args.stop_after_level3 > 0
                    and level3_at is not None
                    and s["requests"] >= level3_at + args.stop_after_level3
                ):
                    stop_reason = "level3-grace"
                    break
            if not alive:
                break
            if now >= args.max_seconds:
                stop_reason = "timeout"
                break
            time.sleep(0.05)
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=5)

    first = {1: None, 2: None, 3: None}
    for row in log:
        for lvl in (1, 2, 3):
            if first[lvl] is None and row["level"] >= lvl:
                first[lvl] = row["requests"]
    run = {
        "name": args.name,
        "style": args.style,
        "simulated": True,
        "sim_notes": "scripted/simulated agent traffic, not a real human",
        "session_id": session_id,
        "admin": args.admin,
        "cmd": cmd,
        "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "duration_s": round(time.monotonic() - start, 2),
        "stop_reason": stop_reason,
        "admin_observed_poll_requests_to_level": {str(k): v for k, v in first.items() if v is not None},
        "samples": [dict((k, v) for k, v in row.items() if k != "key") for row in log],
        "final": log[-1] if log else None,
    }
    os.makedirs(args.out_dir, exist_ok=True)
    path = os.path.join(args.out_dir, args.name + ".json")
    with open(path, "w") as f:
        json.dump(run, f, indent=2)
    with open(os.path.join(args.out_dir, "index.jsonl"), "a") as f:
        f.write(json.dumps({k: run[k] for k in (
            "name", "style", "session_id", "duration_s", "stop_reason",
            "admin_observed_poll_requests_to_level", "final")}) + "\n")
    print(json.dumps({k: run[k] for k in ("name", "style", "session_id", "duration_s", "stop_reason", "admin_observed_poll_requests_to_level")}))


if __name__ == "__main__":
    main()
