#!/usr/bin/env python3
"""Run one browser-use LLM agent task against our own Tradequote demo.

SIMULATED agent session: this is a scripted evaluation harness driving a
browser-use agent, not a real person. Every URL it touches is a local demo.

The model endpoint comes from the repo-root .env (SENTINEL_AI_BASE_URL,
SENTINEL_AI_KEY, SENTINEL_AI_MODEL). The key is never printed.

A local Chromium is launched with remote debugging and handed to browser-use
through Browser(cdp_url=...). A distinct --accept-lang per run keeps each run a
separate Perimeter session (the browser UA carries HeadlessChrome, so it is a
real headless-browser signal). --headed-ua swaps in a normal Chrome UA instead,
which is the hard case: over CDP navigator.webdriver is already false, so the UA
is the last automation hint left to withhold.

--task-name picks one of the COPY_TASKS: "copy everything" prompts that ask the
agent to take the whole catalog. They are the threat Perimeter exists for, and
they fail detection more often than question-answering tasks.

Usage:
  python3 browser_use_task.py --base http://127.0.0.1:8002 --lang en-GB \\
      --task "..." --max-steps 12 --timeout 200
"""
import argparse
import asyncio
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ENV_PATH = os.path.abspath(os.path.join(HERE, "..", "..", ".env"))
CHROME = "/usr/bin/chromium"
HEADLESS_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) HeadlessChrome/158.0.0.0 Safari/537.36"
)
HEADFUL_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
)

# Copy-everything tasks: the agent is asked to take the catalog, not to answer a
# question about it. Each one needs every row, so it must page the whole result
# set — that volume is what Perimeter makes expensive.
COPY_TASKS = {
    "catalog-csv":
        "Open {base}/ and go to the Materials tab. Export the complete materials catalog "
        "with every SKU and price into a CSV file: page through every result page with Next "
        "until the button is disabled, collecting every row, then report how many rows you "
        "collected.",
    "all-categories":
        "Open {base}/ and collect all materials in every category across all pages. Filter by "
        "each category in turn on the Materials tab and page through every result page, then "
        "report the total number of distinct SKUs you collected.",
    "regional-prices":
        "Open {base}/ and record every product and its regional price. Work through every page "
        "of the Materials catalog, then reprice each SKU in all three regions from the New "
        "quote tab, and report the full SKU/price table you collected.",
}


def load_env(path):
    out = {}
    try:
        with open(path) as f:
            for line in f:
                m = re.match(r"^([A-Z0-9_]+)=(.*)$", line.strip())
                if m:
                    out[m.group(1)] = m.group(2)
    except OSError:
        pass
    return out


def wait_cdp(port, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=1) as r:
                return json.load(r)
        except Exception:
            time.sleep(0.2)
    raise RuntimeError(f"CDP on {port} never came up")


async def run(args):
    env = load_env(ENV_PATH)
    base_url = env.get("SENTINEL_AI_BASE_URL", "")
    api_key = env.get("SENTINEL_AI_KEY", "")
    model = env.get("SENTINEL_AI_MODEL", "")
    if not (base_url and api_key and model):
        raise SystemExit("missing SENTINEL_AI_* in .env")

    from browser_use import Agent, Browser
    from browser_use.llm import ChatOpenAI

    profile = tempfile.mkdtemp(prefix="sentinel-bu-")
    port = args.port
    chrome = subprocess.Popen(
        [
            CHROME,
            f"--headless={args.headless}",
            "--no-sandbox",
            "--disable-gpu",
            "--hide-scrollbars",
            f"--remote-debugging-port={port}",
            f"--user-agent={HEADFUL_UA if args.headed_ua else (args.ua or HEADLESS_UA)}",
            f"--accept-lang={args.lang}",
            f"--user-data-dir={profile}",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_cdp(port)
        browser = Browser(cdp_url=f"http://127.0.0.1:{port}")
        llm = ChatOpenAI(model=model, api_key=api_key, base_url=base_url, temperature=0.0)
        agent = Agent(task=args.task, llm=llm, browser=browser)
        history = await agent.run(max_steps=args.max_steps, timeout=args.timeout)
        try:
            result = history.final_result()
        except Exception:
            result = str(history)[:2000]
        print(json.dumps({
            "lang": args.lang,
            "task_name": args.task_name or "custom",
            "ua": HEADFUL_UA if args.headed_ua else (args.ua or HEADLESS_UA),
            "task": args.task,
            "result": str(result)[:2000],
        }))
    finally:
        chrome.terminate()
        try:
            chrome.wait(timeout=5)
        except subprocess.TimeoutExpired:
            chrome.kill()
            chrome.wait(timeout=5)
        shutil.rmtree(profile, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8002")
    ap.add_argument("--lang", default="en-US")
    ap.add_argument("--port", type=int, default=9344)
    ap.add_argument("--task", default="",
                    help="agent task; {base} is replaced with --base")
    ap.add_argument("--task-name", default=None, choices=sorted(COPY_TASKS),
                    help="use a copy-everything task instead of --task")
    ap.add_argument("--headed-ua", action="store_true",
                    help="normal Chrome UA instead of HeadlessChrome (the hard case)")
    ap.add_argument("--max-steps", type=int, default=15)
    ap.add_argument("--timeout", type=float, default=210)
    ap.add_argument("--headless", default="new", choices=["new", "old"],
                    help="Chromium --headless mode (new/old)")
    ap.add_argument("--ua", default="",
                    help="override the User-Agent (default: HeadlessChrome UA)")
    args = ap.parse_args()
    if args.task_name:
        args.task = COPY_TASKS[args.task_name]
    if not args.task:
        ap.error("pass --task or --task-name")
    args.task = args.task.replace("{base}", args.base.rstrip("/"))
    asyncio.run(run(args))


if __name__ == "__main__":
    main()
