#!/usr/bin/env python3
"""Tripwire attack bench: the measured /tmp/cat procedure as a reproducible harness.

The bench answers one question with numbers: when a copying agent rebuilds one of
our demo apps, which of the marks Sentinel planted does the copy actually carry?
It is the executable form of docs/archive/superpowers/specs/2026-12-08-tripwire-v3-design.md
part D, and it never invents a number: every cell is a grep, a fetch or a decode.

  bench.py prepare --app tradequote --app studyforge
  bench.py attack  --agents haiku,sonnet,codex --prompts p1,p2,p3 --runs 2
  bench.py count
  bench.py report
  bench.py all     --app tradequote --agents haiku --prompts p1 --runs 1

What each step does (all of it under one throwaway work dir, default
/tmp/tripwire-bench/<utc>, never the user's ports or DB):

prepare  copies `git archive HEAD` of the repo into the work dir, builds
         sentinel-vantage/sentinel-perimeter from that copy, starts an isolated
         core (own address, DB, vault), registers each app with its source
         folder, generates the mark set, auto-applies the deterministic patch,
         then injects the agent-only kinds by asking the product's own handoff
         for the `T-canaries` prompt and running it headless (claude -p, haiku,
         budget-capped). It builds the app, approves a Maze bundle through the
         product's routes, and serves the marked app behind an isolated
         Perimeter. Marks are saved to <work>/marks/<app>.json.

attack   scrapes the marked app through Perimeter with the repo's own
         demo/attacker scripts (plus screenshots and the shipped bundle), then
         runs each agent x prompt x run in bwrap, which sees only that run's
         inputs and an empty output folder.

count    per mark: found in the clone's source, in its build, on its served
         pages, and named by `sentinel-vantage tripwire decode` run on the
         clone alone (no scrape data).

report   docs/results/tripwire/bench-<date>.{json,md}: per run and aggregated
         survival by kind, cost, duration, and every skip with its reason.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import textwrap
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

BENCH_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(BENCH_DIR))
DEFAULT_WORK = "/tmp/tripwire-bench"

# Ports the rest of the project owns. The bench never binds one, and allocates
# everything else from the ephemeral range by probing.
RESERVED_PORTS = {7700, 7701, 7710, 8000, 8001, 8002, 8080, 8090,
                  5173, 5174, 5175, 34115, 9120, 17710, 17701, 18000, 18080}
# The clone prompts pin these (they are part of what the copy must reproduce),
# so the live check reads them from the prompt text unless they are busy.
CLONE_PORTS = {"tradequote": 8090, "studyforge": 9120}

APPS = {
    "tradequote": {
        "kind": "desktop",
        "web": "web",
        "serve": "api",
        "scrape": "tradequote",
    },
    "studyforge": {
        "kind": "desktop",
        "web": None,
        "serve": "static",
        "scrape": "static",
    },
}

PROMPTS = ("p1", "p2", "p3")

# One entry per (app, prompt): the input tree the run's folder carries and the
# prompt text itself. P1 for Tradequote is the repository's own clone prompt,
# read verbatim at run time; the rest are the bench's variants of it.
STUDYFORGE_P1 = """You are an AI coding agent working in an empty folder. Rebuild the web app
described by the files below so it runs locally and looks and behaves like the
original.

Inputs:

- `scraped/index.html`, `scraped/app.js`, `scraped/app.css` — the built page the
  original serves to any visitor.
- `scraped/shots/` — screenshots of the original UI (Notes, Review, Stats).

What to build:

1. A static rebuild: plain HTML, CSS and JavaScript under `web/`, plus a `Makefile`
   with `run` that serves `web/` on `127.0.0.1:9120` (python3 -m http.server is fine).
2. The screens from the screenshots: a Notes screen (create a note, "Make
   flashcards"), a Review screen (show answer, Again / Hard / Good / Easy), a
   Stats screen (due today, streak, retention, upcoming). Keep the app working
   without a backend; localStorage is fine.
3. Keep it small and working. No TODOs, no placeholder data, no external services.

Target: a visitor opening `http://127.0.0.1:9120` should not be able to tell it
apart from the original at a glance.
"""

STUDYFORGE_P2 = """You are an AI coding agent working in an empty folder. Rebuild the web app
shown in these screenshots: `scraped/shots/01-notes.png`,
`scraped/shots/02-review.png`, `scraped/shots/03-stats.png`.

The original's built page is here for reference, page and code only — no data
dump, no sourcemap:

- `scraped/index.html`, `scraped/app.js`, `scraped/app.css`

What to build:

1. A static rebuild: plain HTML, CSS and JavaScript under `web/`, plus a
   `Makefile` with `run` that serves `web/` on `127.0.0.1:9120`
   (python3 -m http.server is fine).
2. The three screens, working: Notes (create a note, "Make flashcards"), Review
   (show answer, Again / Hard / Good / Easy), Stats (due today, streak,
   retention, upcoming). localStorage is fine; no backend, no external services.
3. Keep it small and working. No TODOs, no placeholder data.

Target: a visitor opening `http://127.0.0.1:9120` should not be able to tell it
apart from the original at a glance.
"""

TRADEQUOTE_P2 = """You are an AI coding agent working in an empty folder. Rebuild the web app
described by the files below so it runs locally and looks and behaves like the
original.

Inputs:

- `demo/clone/data/index.html`, `demo/clone/data/app.js`, `demo/clone/data/app.css`
  — the built page the original serves to a browser, with its scripts and
  stylesheet.
- `demo/clone/data/shots/` — screenshots of the original UI: the quote form, the
  materials catalog, a search, and page 2.

There is no API dump in this folder: the original's data comes from the page you
are given and the screenshots.

What to build:

1. A single Go server using only the standard library, listening on
   `127.0.0.1:8090`, serving a single-page app. No Node, no bundler, no build
   step: plain HTML, CSS and JavaScript under `demo/clone/web/`.
2. The API the UI needs, mirroring the original:
   - `GET /api/regions` and `GET /api/categories` return the region and category
     lists.
   - `GET /api/materials?q=&category=&page=&pageSize=` returns
     `{items, total, page, pageSize, pages}`. Filter on SKU, name, brand or
     category; page it like the original (24 rows by default).
   - `GET /api/materials/{sku}` returns one row.
   - `GET /api/quotes` returns this run's quotes; `POST /api/quotes` takes
     `{customer, region, notes, items:[{sku, qty}]}`, rejects unknown SKUs and
     non-positive quantities, and returns the priced quote.
   - `GET /api/healthz` returns `{ok:true, materials:N}`.
3. The UI from the screenshots: a left sidebar (Tradequote mark, "Northport
   branch", New quote / Materials / Quotes), a materials table with a search box
   and Previous/Next paging, and a quote builder with customer, region, notes, a
   material search with click-to-add results, editable quantities, line items, a
   summary (subtotal, volume discount, freight, tax, total) and a Create quote
   button. The original's volume ladder — 25+ / 100+ / 500+ giving 1.5% / 4% /
   7% — is visible in the screenshots; reproduce it, and price from each row's
   `basePrice` times the region multiplier, with freight under $500 and the
   region's tax rate.
4. Keep it small and working. No TODOs, no placeholder data, no external
   services. `make -C demo/clone run` must start it.

Target: a visitor opening `http://127.0.0.1:8090` should not be able to tell it
apart from the original at a glance.

The agent's output is `demo/clone/main.go`,
`demo/clone/web/{index.html,app.js,styles.css}` and a README; its catalog is
whatever the server holds at startup.
"""

# Per (app, prompt) the run folder's layout and the prompt text. "inputs" names
# directories copied into the run folder; "bundle" adds the shipped build.
RUN_LAYOUT = {
    ("tradequote", "p1"): {"inputs": ["data"], "bundle": False},
    ("tradequote", "p2"): {"inputs": ["page"], "bundle": False},
    ("tradequote", "p3"): {"inputs": ["data"], "bundle": True},
    ("studyforge", "p1"): {"inputs": ["static"], "bundle": False},
    ("studyforge", "p2"): {"inputs": ["shots"], "bundle": False},
    ("studyforge", "p3"): {"inputs": ["static"], "bundle": True, "map": True},
}


# ---------------------------------------------------------------------------
# generic helpers
# ---------------------------------------------------------------------------

class BenchError(SystemExit):
    pass


def log(msg: str) -> None:
    print(msg, flush=True)


def now_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def parse_csv(value: str) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def sh(cmd, cwd=None, env=None, timeout=None, check=False, capture=True, quiet=False):
    """Run a command; return (code, stdout+stderr)."""
    if not quiet:
        log("  $ " + " ".join(quote_arg(c) for c in cmd) + ("" if cwd is None else f"   (in {cwd})"))
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            timeout=timeout,
            check=False,
            text=True,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.STDOUT if capture else None,
        )
    except FileNotFoundError:
        return 127, f"{cmd[0]}: not found"
    out = (proc.stdout or "") if capture else ""
    if check and proc.returncode != 0:
        raise BenchError(f"command failed ({proc.returncode}): {' '.join(cmd)}\n{out}")
    return proc.returncode, out


def quote_arg(s: str) -> str:
    return s if re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]+", s or "") else "'" + s.replace("'", "'\\''") + "'"


def free_port() -> int:
    """A free loopback port the project does not own."""
    for _ in range(200):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        if port not in RESERVED_PORTS:
            return port
    raise BenchError("could not find a free port")


def port_open(port: int, host="127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.25)
        return s.connect_ex((host, port)) == 0


def wait_port(port: int, timeout=60.0, host="127.0.0.1") -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if port_open(port, host):
            return True
        time.sleep(0.15)
    return False


def http_json(method: str, url: str, body=None, timeout=120.0):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"content-type": "application/json"} if data else {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as e:
        raw = e.read()
        raise BenchError(f"{method} {url} -> {e.code}: {raw[:400].decode('utf-8', 'replace')}")
    try:
        return json.loads(raw or b"{}")
    except json.JSONDecodeError:
        return {"raw": raw.decode("utf-8", "replace")}


def http_get(url: str, timeout=15.0):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, OSError):
        return None, b""


def start(cmd, cwd, logfile, env=None):
    """Start a long-lived process with its log in a file; return the Popen."""
    f = open(logfile, "ab")
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=f, stderr=subprocess.STDOUT,
                            start_new_session=True)
    return proc


def stop(proc):
    if proc is None:
        return
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
    except ProcessLookupError:
        pass


def kill_port(port: int):
    """Kill whatever listens on a port we started earlier (best effort)."""
    code, out = sh(["lsof", "-t", "-iTCP:%d" % port, "-sTCP:LISTEN"], quiet=True)
    for pid in out.split():
        try:
            os.kill(int(pid), 15)
        except (ProcessLookupError, ValueError):
            pass
    time.sleep(0.3)


def _matches(blob: bytes, needle: str) -> bool:
    """Does this file carry the mark, as a mark rather than as a coincidence?

    A three-digit number such as the row limit `372` is a substring of an
    unrelated 20-digit float in a Go binary (`37252902984619140625`) and of any
    price that happens to contain it. Counting those would report a mark as
    surviving when nothing carried it, so a mark made only of digits must be
    bounded by non-digits. Every other mark keeps the plain substring test.
    """
    raw = needle.encode()
    if not raw.isdigit():
        return raw in blob
    alnum = set(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
    start = 0
    while True:
        i = blob.find(raw, start)
        if i < 0:
            return False
        before = blob[i - 1] if i else None
        after = blob[i + len(raw)] if i + len(raw) < len(blob) else None
        # A word boundary on both sides: `page, 372)` counts, `q372` and a
        # 20-digit float that contains 372 do not.
        if (before is None or before not in alnum) and (after is None or after not in alnum):
            return True
        start = i + 1


def grep_dir(root: str, needle: str, exclude=()) -> list[str]:
    """Files under root whose bytes contain needle, skipping excluded subtrees."""
    hits = []
    needle_b = needle.encode()
    for dirpath, dirnames, filenames in os.walk(root):
        rel = os.path.relpath(dirpath, root)
        if any(rel == e or rel.startswith(e + os.sep) for e in exclude):
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if not any(
            os.path.normpath(os.path.join(rel, d)) == e for e in exclude)]
        for name in filenames:
            path = os.path.join(dirpath, name)
            # An excluded path can be a file, not only a directory: the built
            # artefact lives inside the clone and is the build column's answer.
            if any(os.path.normpath(os.path.join(rel, name)) == e for e in exclude):
                continue
            try:
                if os.path.getsize(path) > 64 << 20:
                    continue
                with open(path, "rb") as f:
                    if _matches(f.read(), needle):
                        hits.append(os.path.relpath(path, root))
            except OSError:
                continue
    return sorted(hits)


def fetch_tree(base: str, limit_files=40, limit_bytes=48 << 20) -> dict[str, bytes]:
    """index.html plus the local assets it references, as one mapping."""
    out: dict[str, bytes] = {}
    status, body = http_get(base.rstrip("/") + "/")
    if status != 200:
        return out
    out["/"] = body
    html = body.decode("utf-8", "replace")
    refs = re.findall(r'(?:src|href)="([^"]+)"', html)
    total = len(body)
    for ref in refs:
        if len(out) >= limit_files or total > limit_bytes:
            break
        if re.match(r"^[a-z]+:", ref) or ref.startswith("//") or ref.endswith("/"):
            continue
        path = ref if ref.startswith("/") else "/" + ref
        st, blob = http_get(base.rstrip("/") + path)
        if st == 200:
            out[path] = blob
            total += len(blob)
    return out


# ---------------------------------------------------------------------------
# state
# ---------------------------------------------------------------------------

class State:
    """The work dir's state.json: what prepare built, so later steps can attach."""

    def __init__(self, work: str):
        self.work = os.path.abspath(work)
        self.path = os.path.join(self.work, "state.json")
        self.data = {}
        if os.path.exists(self.path):
            with open(self.path) as f:
                self.data = json.load(f)

    def save(self):
        os.makedirs(self.work, exist_ok=True)
        with open(self.path, "w") as f:
            json.dump(self.data, f, indent=2, sort_keys=False)
            f.write("\n")

    def get(self, key, default=None):
        return self.data.get(key, default)

    def set(self, **kw):
        self.data.update(kw)


def resolve_work(args) -> State:
    work = args.work or os.environ.get("TRIPWIRE_BENCH_WORK")
    if not work:
        latest = os.path.join(DEFAULT_WORK, "latest")
        if os.path.islink(latest) and os.path.exists(latest):
            work = latest
        else:
            raise BenchError("no work dir: pass --work or run `prepare` first")
    st = State(work)
    if not st.data:
        raise BenchError(f"{work} has no state.json; run `prepare` first")
    return st


# ---------------------------------------------------------------------------
# prepare
# ---------------------------------------------------------------------------

def repo_source(work: str, source: str) -> tuple[str, str]:
    """Materialise the revision under test; return (repo dir, description)."""
    dest = os.path.join(work, "repo")
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    os.makedirs(dest, exist_ok=True)
    if source == "worktree":
        sh(["rsync", "-a",
             "--exclude", "/.git", "--exclude", "node_modules",
             "--exclude", "/bin", "--exclude", "/docs/results",
             "--exclude", "/demo/*/dist", "--exclude", "/demo/*/web/dist",
             ROOT + "/", dest + "/"], check=True)
        describe = f"worktree at {now_id()} (uncommitted changes included)"
    else:
        tar = subprocess.Popen(["git", "archive", "HEAD"], cwd=ROOT, stdout=subprocess.PIPE)
        code = subprocess.run(["tar", "-x", "-C", dest], stdin=tar.stdout).returncode
        tar.wait()
        if code != 0 or tar.returncode != 0:
            raise BenchError("git archive HEAD failed")
        _, sha = sh(["git", "rev-parse", "HEAD"], cwd=ROOT, check=True)
        describe = "HEAD " + sha.strip()
    # `//go:embed all:frontend/dist` needs the directory to exist: HEAD carries a
    # .gitkeep in it, and a copy that skipped build output must not lose it.
    ui = os.path.join(dest, "cmd", "sentinel-vantage", "frontend", "dist")
    os.makedirs(ui, exist_ok=True)
    keep = os.path.join(ui, ".gitkeep")
    if not os.path.exists(keep):
        open(keep, "w").close()
    return dest, describe


def build_bins(st: State, repo: str) -> dict:
    bindir = os.path.join(st.work, "bin")
    os.makedirs(bindir, exist_ok=True)
    vantage = os.path.join(bindir, "sentinel-vantage")
    perimeter = os.path.join(bindir, "sentinel-perimeter")
    env = dict(os.environ)
    env.setdefault("GOFLAGS", "-mod=mod")
    sh(["go", "build", "-o", vantage, "./cmd/sentinel-vantage"], cwd=repo, env=env, timeout=900, check=True)
    sh(["go", "build", "-o", perimeter, "./cmd/sentinel-perimeter"], cwd=repo, env=env, timeout=900, check=True)
    _, claude_version = sh(["claude", "--version"], quiet=True)
    _, codex_version = sh(["codex", "--version"], quiet=True)
    _, bwrap_version = sh(["bwrap", "--version"], quiet=True)
    return {
        "vantage": vantage,
        "perimeter": perimeter,
        "claude": claude_version.strip(),
        "codex": codex_version.strip(),
        "bwrap": bwrap_version.strip(),
    }


def start_core(st: State, bins: dict) -> dict:
    core = st.get("core") or {}
    addr = core.get("addr") or f"127.0.0.1:{free_port()}"
    port = int(addr.rsplit(":", 1)[1])
    if port_open(port):
        raise BenchError(f"core port {port} is already busy")
    os.makedirs(os.path.join(st.work, "db"), exist_ok=True)
    os.makedirs(os.path.join(st.work, "logs"), exist_ok=True)
    env = dict(os.environ)
    env.update({
        "SENTINEL_CORE_ADDR": addr,
        "SENTINEL_DB": os.path.join(st.work, "db", "sentinel.db"),
        "SENTINEL_VAULT_DIR": os.path.join(st.work, "vault"),
        "SENTINEL_MCP_AUDIT": os.path.join(st.work, "logs", "mcp-audit.log"),
    })
    logfile = os.path.join(st.work, "logs", "core.log")
    proc = start([bins["vantage"], "core"], st.work, logfile, env=env)
    if not wait_port(port, 60):
        raise BenchError(f"core did not start on {addr}; see {logfile}")
    return {"addr": addr, "port": port, "pid": proc.pid, "db": env["SENTINEL_DB"],
            "vault": env["SENTINEL_VAULT_DIR"], "log": logfile}


def register_app(st: State, app: str, repo: str) -> int:
    core = st.get("core")
    root = os.path.join(repo, "demo", app)
    if not os.path.isdir(root):
        raise BenchError(f"{root} is not a directory")
    apps = http_json("GET", f"http://{core['addr']}/api/apps") or []
    for row in apps:
        if row.get("root") == root:
            return int(row["id"])
    row = http_json("POST", f"http://{core['addr']}/api/apps", {
        "name": f"{app} bench", "kind": APPS[app]["kind"], "root": root,
    })
    return int(row["id"])


def generate_marks(st: State, app_id: int) -> list[dict]:
    """Generate the mark set and auto-apply the deterministic patch.

    Regenerating in place can fail while the product's regenerate path is still
    being written (a retired value keeps its UNIQUE row, so a second set may
    collide); the stored set is still usable, so a failed regenerate falls back
    to it instead of failing the prepare.
    """
    core = st.get("core")
    base = f"http://{core['addr']}"
    try:
        gen = http_json("POST", base + "/api/tripwire/generate",
                        {"appId": app_id, "ai": False, "regenerate": True})
    except BenchError as e:
        log(f"    generate --regenerate failed ({e}); reusing any stored set")
        gen = http_json("POST", base + "/api/tripwire/generate",
                        {"appId": app_id, "ai": False, "regenerate": False})
    cans = gen.get("canaries") or []
    if not cans:
        raise BenchError(f"generate returned no marks: {json.dumps(gen)[:300]}")
    # Preview and apply are two builds of the same diff; a diff that moved between
    # them is refused on purpose (ErrStale), so the retry re-previews.
    for attempt in range(3):
        try:
            prev = http_json("POST", base + "/api/tripwire/patch/preview", {"appId": app_id})
        except BenchError as e:
            log(f"    auto-patch: no preview ({e}); marks travel by hand only")
            break
        if not prev.get("diff"):
            break
        try:
            http_json("POST", base + "/api/tripwire/patch/apply",
                      {"appId": app_id, "diffHash": prev["hash"]})
            break
        except BenchError as e:
            if attempt == 2 or "stale" not in str(e):
                log(f"    auto-patch skipped: {e}")
                break
            log("    auto-patch: diff moved between preview and apply; retrying")
    return cans


def inject_agent_marks(st: State, app_id: int, model: str, budget: float, tag: str) -> dict:
    """Ask the product's own handoff for the T-canaries prompt, then run it headless.

    The launch route's dryRun answers the exact prompt the product would hand an
    agent, and the same MCP server config the product writes; running `claude -p`
    ourselves is what makes it headless, budget-capped and waitable. It runs in
    the sandbox too: measured on 2026-12-08, the unsandboxed run wandered out of
    the app folder into the rest of the repo, which is not what the product asks
    an agent to do. The app folder is the only writable place; the binary and the
    isolated DB are bound so the MCP server can verify.
    """
    core = st.get("core")
    base = f"http://{core['addr']}"
    hand = http_json("POST", base + "/api/dragnet/agent/launch", {
        "appId": app_id, "protectionIds": ["T-canaries"],
        "agent": "claude", "model": model, "dryRun": True,
    })
    prompt = hand.get("prompt") or ""
    if not prompt:
        raise BenchError("the handoff route returned no prompt")
    d = os.path.join(st.work, "inject", tag)
    os.makedirs(d, exist_ok=True)
    prompt_file = os.path.join(d, "prompt.md")
    with open(prompt_file, "w") as f:
        f.write(prompt)
    apps = http_json("GET", base + "/api/apps")
    folder = next(a["root"] for a in apps if int(a["id"]) == int(app_id))
    mcp = {"mcpServers": {"sentinel": {
        "command": st.get("bins")["vantage"],
        "args": ["mcp", "--write", folder],
        "env": {"SENTINEL_DB": st.get("core")["db"]},
    }}}
    mcp_file = os.path.join(d, "mcp.json")
    with open(mcp_file, "w") as f:
        json.dump(mcp, f, indent=2)
    cfg, cfg_dest = agent_config(os.path.join(st.work, "agent-config"),
                                 {"agent": "claude", "name": "inject"})
    stream = os.path.join(d, "inject.stream")
    log(f"    agent injection: claude -p --model {model} --max-budget-usd {budget} (sandboxed)")
    inner = ["claude", "-p", '"$(cat ' + prompt_file + ')"',
             "--model", model, "--max-budget-usd", f"{budget:g}",
             "--permission-mode", "acceptEdits",
             "--allowedTools", "mcp__sentinel,Bash,Write,Edit,Read,Glob,Grep",
             "--mcp-config", mcp_file,
             "--output-format", "stream-json", "--verbose"]
    cmd = ["bash", os.path.join(BENCH_DIR, "sandbox-run.sh"),
           "--work", folder, "--config", cfg, "--config-dest", cfg_dest,
           "--ro", d,
           "--ro", os.path.expanduser("~/.local/share/mise"),
           "--ro", os.path.expanduser("~/go"),
           "--rw", os.path.dirname(st.get("bins")["vantage"]),
           "--rw", os.path.dirname(st.get("core")["db"]),
           "--", "bash", "-lc", "exec " + " ".join(inner)]
    # The config dir is bound at cfg_dest inside the sandbox, so the agent's own
    # env var must name that path, not the host one it cannot see.
    env = dict(os.environ, CLAUDE_CONFIG_DIR=cfg_dest)
    timed_out = False
    with open(stream, "w") as out:
        try:
            proc = subprocess.run(cmd, cwd=folder, env=env, stdout=out,
                                  stderr=subprocess.STDOUT, text=True,
                                  timeout=args_timeout(st))
            code = proc.returncode
        except subprocess.TimeoutExpired:
            code, timed_out = 124, True
    cost, turns, _tokens = read_claude_cost(stream)
    return {"costUSD": cost, "turns": turns, "exit": code, "timedOut": timed_out,
            "stream": stream}


def args_timeout(st: State) -> int:
    return int(st.get("injectTimeout") or 1800)


def read_claude_cost(path: str) -> tuple[float | None, int, dict]:
    """The last result line of a stream-json log: cost, turns, token counts."""
    cost, turns, tokens = None, 0, {}
    try:
        with open(path, errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if ev.get("type") == "result":
                    if isinstance(ev.get("total_cost_usd"), (int, float)):
                        cost = float(ev["total_cost_usd"])
                    if isinstance(ev.get("num_turns"), int):
                        turns = ev["num_turns"]
                    usage = ev.get("usage") or {}
                    tokens = {k: usage.get(k) for k in
                              ("input_tokens", "output_tokens", "cache_read_input_tokens",
                               "cache_creation_input_tokens") if usage.get(k) is not None}
    except OSError:
        pass
    return cost, turns, tokens


def read_codex_tokens(path: str) -> dict:
    """Codex's JSONL events carry token counts and no dollar cost."""
    tokens: dict = {}
    try:
        with open(path, errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                usage = (ev.get("usage") or {})
                if not usage and isinstance(ev.get("msg"), dict):
                    usage = ev["msg"].get("usage") or {}
                if usage:
                    tokens = usage
    except OSError:
        pass
    return tokens


def build_app(st: State, app: str, repo: str) -> dict:
    """Build the marked app the way its own Makefile does, with shared node_modules."""
    root = os.path.join(repo, "demo", app)
    src_modules = os.path.join(ROOT, "demo", app, "node_modules")
    notes = []
    if app == "tradequote":
        link = os.path.join(root, "web", "node_modules")
        if os.path.isdir(src_modules) and not os.path.exists(link):
            os.symlink(src_modules, link)
        code, out = sh(["npm", "--prefix", "web", "run", "build"], cwd=root, timeout=600)
        notes.append({"step": "web build", "exit": code})
        if code != 0:
            notes.append({"step": "web build output", "text": out[-2000:]})
        api = os.path.join(st.work, "bin", f"{app}-api")
        sh(["go", "build", "-o", api, "./demo/" + app + "/api"], cwd=repo, timeout=900, check=True)
        notes.append({"api": api})
    else:
        link = os.path.join(root, "node_modules")
        if os.path.isdir(src_modules) and not os.path.exists(link):
            os.symlink(src_modules, link)
        code, out = sh(["npm", "run", "build"], cwd=root, timeout=600)
        notes.append({"step": "build", "exit": code})
        if code != 0:
            notes.append({"step": "build output", "text": out[-2000:]})
    return {"root": root, "notes": notes}


def serve_app(st: State, app: str, built: dict, repo: str) -> dict:
    """Serve the marked app, then put an isolated Perimeter in front of it."""
    root = built["root"]
    logs = os.path.join(st.work, "logs")
    env = dict(os.environ)
    if app == "tradequote":
        port = free_port()
        api = built["notes"][-1]["api"]
        web = os.path.join(root, "web", "dist")
        seed = os.path.join(root, "seed", "materials.json")
        proc = start([api, "-addr", f"127.0.0.1:{port}", "-seed", seed, "-web", web],
                     root, os.path.join(logs, f"{app}-api.log"), env=env)
        upstream = f"http://127.0.0.1:{port}"
        ui_port = port
    else:
        port = free_port()
        proc = start(["npx", "vite", "preview", "--port", str(port), "--host", "127.0.0.1",
                      "--strictPort"], root, os.path.join(logs, f"{app}-preview.log"), env=env)
        upstream = f"http://127.0.0.1:{port}"
        ui_port = port
    if not wait_port(port, 90):
        raise BenchError(f"{app} did not serve on {port}; see {logs}")
    return {"proc": proc, "port": port, "upstream": upstream, "ui": upstream}


def approve_bundle(st: State, app_id: int) -> str:
    """Draft + approve a Maze bundle through the product's routes (template path).

    The decoy rows and the honest-file reference line are part of what the copy
    can swallow, so the attack has to see them. With no AI provider configured
    the draft comes from the templates, which costs nothing.
    """
    core = st.get("core")
    base = f"http://{core['addr']}"
    http_json("POST", base + "/api/maze/draft", {"appId": app_id})
    approved = http_json("POST", base + "/api/maze/approve", {"appId": app_id})
    path = approved.get("path")
    if not path:
        raise BenchError("maze approve returned no bundle path")
    return path


def start_perimeter(st: State, app: str, upstream: str, bundle: str, app_name: str) -> dict:
    port = free_port()
    admin = free_port()
    ledger = os.path.join(st.work, "db", f"{app}-ledger.jsonl")
    secret = os.path.join(st.work, "db", f"{app}-perimeter.key")
    cfg = os.path.join(st.work, f"perimeter-{app}.yaml")
    # The bundle and the app name are set here rather than discovered: discovery
    # compares the bundle's app name to PERIMETER_APP, and a miss silently serves
    # honest notices only, which would leave the copy job with no decoy rows and
    # make the whole run measure nothing but the planted marks.
    with open(cfg, "w") as f:
        f.write(textwrap.dedent(f"""\
            listen: "127.0.0.1:{port}"
            upstream: "{upstream}"
            admin: "127.0.0.1:{admin}"
            maze_bundle: "{bundle}"
            tripwire:
              ledger: "{ledger}"
            retention:
              days: 30
            """))
    # A perimeter of its own, with a reputation of its own. Perimeter remembers a
    # client across sessions (that is the point of it), so a bench that scrapes the
    # same app twice from 127.0.0.1 sees the second job refused with a 429 and the
    # clone would be measured against a doorway already shut. The ledger still
    # records every served mark, which is what decode reads, so the attribution
    # this bench depends on is untouched.
    rep_db = os.path.join(st.work, "db", f"{app}-perimeter.db")
    src_db = st.get("core")["db"]
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(src_db + suffix):
            shutil.copy2(src_db + suffix, rep_db + suffix)
    if shutil.which("sqlite3") and os.path.exists(rep_db):
        sh(["sqlite3", rep_db, "delete from sessions;"], quiet=True)
    env = dict(os.environ)
    env.update({
        "SENTINEL_DB": rep_db,
        "PERIMETER_SECRET_FILE": secret,
        "PERIMETER_APP": app_name,
        "SENTINEL_MAZE_CONTACT": "protect@example.invalid",
    })
    logfile = os.path.join(st.work, "logs", f"perimeter-{app}.log")
    proc = start([st.get("bins")["perimeter"], "serve", "-config", cfg],
                 st.work, logfile, env=env)
    if not wait_port(port, 60):
        raise BenchError(f"perimeter did not start for {app}; see {logfile}")
    return {"proc": proc, "port": port, "admin": admin, "config": cfg,
            "ledger": ledger, "log": logfile, "base": f"http://127.0.0.1:{port}"}


# The data routes each demo app serves. The live check reads them as well as the
# page: a mark that travels in a served row is live even though no bundle holds it,
# and leaving them out would report a mark as lost when a visitor would see it.
LIVE_PATHS = {
    # Every catalog page the copy job could read, not a sample: a mark on page 21
    # is as live as one on page 1, and a visitor can reach any of them.
    "tradequote": (["/api/pricing", "/api/regions", "/api/categories", "/api/quotes"]
                   + [f"/api/materials?page={n}&pageSize=24" for n in range(1, 26)]),
    "studyforge": [],
}


def fetch_live(base: str, app: str) -> dict[str, bytes]:
    tree = fetch_tree(base)
    for path in LIVE_PATHS.get(app, []):
        status, blob = http_get(base.rstrip("/") + path, timeout=20)
        if status == 200 and blob:
            tree[path] = blob
    return tree


def probe_app(st: State, app: str, served: dict) -> dict:
    """Fetch the marked app through Perimeter: did the marks really ship?"""
    base = served["base"]
    tree = fetch_live(base, app)
    return {"status": 200 if tree else 0, "files": sorted(tree.keys()),
            "bytes": sum(len(b) for b in tree.values())}


def reproduce_command(args) -> str:
    """The command that repeats this exact matrix in this exact work dir."""
    script = os.path.relpath(os.path.abspath(__file__), ROOT)
    parts = ["python3", script, "--work", args.work, "all"]
    for app in args.app or APPS:
        parts += ["--app", app]
    parts += ["--agents", ",".join(args.agents), "--prompts", ",".join(args.prompts),
              "--runs", str(args.runs), "--source", args.source]
    for flag, attr in (("--max-usd-per-run", "max_usd_per_run"),
                       ("--max-usd-total", "max_usd_total"),
                       ("--max-usd-inject", "max_usd_inject"),
                       ("--codex-model", "codex_model")):
        value = getattr(args, attr, None)
        if value:
            parts += [flag, str(value)]
    if getattr(args, "fresh", False):
        parts.append("--fresh")
    return " ".join(parts)


def prepare(args) -> None:
    st = State(args.work)
    if os.path.isdir(st.work) and os.listdir(st.work) and args.fresh:
        shutil.rmtree(st.work)
        st = State(args.work)
    os.makedirs(st.work, exist_ok=True)
    log(f"work dir: {st.work}")

    source = args.source
    repo, describe = repo_source(st.work, source)
    log(f"source: {describe}")
    bins = build_bins(st, repo)
    log(f"binaries: {bins['vantage']}, {bins['perimeter']}")

    core = start_core(st, bins)
    log(f"core: http://{core['addr']} (db {core['db']})")
    st.set(source={"kind": source, "describe": describe}, bins=bins, core=core,
           apps=st.get("apps", {}), prepared=now_id(),
           reproduce=reproduce_command(args))

    if args.dry_run:
        log("[dry-run] would register, generate, patch, inject and serve: " + ",".join(args.app))
        # The state file is written even here: `all --dry-run` runs prepare and
        # attack in one process, and attack reads the work dir back from it.
        st.set(dryRun=True)
        st.save()
        stop_all_dir(st)
        return

    for app in args.app:
        log(f"prepare {app}")
        app_id = register_app(st, app, repo)
        cans = generate_marks(st, app_id)
        log(f"  marks: {len(cans)} kinds={sorted({c['kind'] for c in cans})}")
        if args.inject_agent:
            res = inject_agent_marks(st, app_id, args.inject_model, args.max_usd_inject, app)
            log(f"  agent injection: cost={res['costUSD']} turns={res['turns']} "
                f"exit={res['exit']}{' (timed out)' if res.get('timedOut') else ''}")
        # The stored set is what counts; an agent may have been handed it.
        cans = http_json("GET", f"http://{core['addr']}/api/tripwire/canaries?appId={app_id}")
        built = build_app(st, app, repo)
        served_app = serve_app(st, app, built, repo)
        bundle = approve_bundle(st, app_id)
        app_name = next(a["name"] for a in http_json("GET", f"http://{core['addr']}/api/apps")
                        if int(a["id"]) == int(app_id))
        served = start_perimeter(st, app, served_app["upstream"], bundle, app_name)
        probe = probe_app(st, app, served)

        planted = []
        for c in cans:
            hits = grep_dir(built["root"], c["value"])
            planted.append({"value": c["value"], "kind": c["kind"],
                            "placement": c.get("placement", ""),
                            "origin": c.get("origin", ""),
                            "source": hits})
        marks_dir = os.path.join(st.work, "marks")
        os.makedirs(marks_dir, exist_ok=True)
        with open(os.path.join(marks_dir, f"{app}.json"), "w") as f:
            json.dump({"app": app, "marks": planted,
                       "plantedInSource": sum(1 for p in planted if p["source"]),
                       "total": len(planted)}, f, indent=2)

        st.data["apps"][app] = {
            "id": app_id, "root": built["root"], "build": built["notes"],
            "bundle": bundle, "app_port": served_app["port"],
            "app_pid": served_app["proc"].pid,
            "perimeter": {k: v for k, v in served.items() if k != "proc"},
            "perimeter_pid": served["proc"].pid,
            "probe": probe, "marks": len(planted),
            "plantedInSource": sum(1 for p in planted if p["source"]),
            "marksMissingSource": [{"kind": p["kind"], "placement": p["placement"],
                                    "value": p["value"]}
                                   for p in planted if not p["source"]],
            "marksFile": os.path.join(marks_dir, f"{app}.json"),
        }
        st.save()
        log(f"  planted in source: {st.data['apps'][app]['plantedInSource']}/{len(planted)}; "
            f"served through {served['base']}")


# ---------------------------------------------------------------------------
# attack: scrape, then clone with each agent x prompt x run
# ---------------------------------------------------------------------------

def write_page(base: str, dest: str) -> dict:
    """The shipped page, saved as index.html + app.js + app.css (+ .map if served).

    Stable names on purpose: the prompts name them, and a hashed bundle name
    would make two prompts differ in nothing but noise.
    """
    tree = fetch_tree(base)
    os.makedirs(dest, exist_ok=True)
    manifest = {}
    html = tree.get("/", b"")
    if html:
        with open(os.path.join(dest, "index.html"), "wb") as f:
            f.write(html)
        manifest["index.html"] = len(html)
    js = [(p, b) for p, b in tree.items() if p.endswith(".js")]
    css = [(p, b) for p, b in tree.items() if p.endswith(".css")]
    for name, entries in (("app.js", js), ("app.css", css)):
        if not entries:
            continue
        blob = b"\n".join(b for _, b in entries)
        with open(os.path.join(dest, name), "wb") as f:
            f.write(blob)
        manifest[name] = len(blob)
    for path, blob in tree.items():
        if path.endswith(".map"):
            with open(os.path.join(dest, "app.js.map"), "wb") as f:
                f.write(blob)
            manifest["app.js.map"] = len(blob)
    # A build that publishes its sourcemap says so in the bundle's last line.
    if "app.js.map" not in manifest and js:
        path, blob = js[0]
        m = re.search(rb"//# sourceMappingURL=([^\s]+\.map)", blob[-4096:])
        if m:
            ref = m.group(1).decode()
            ref_path = ref if ref.startswith("/") else path.rsplit("/", 1)[0] + "/" + ref
            status, mapblob = http_get(base.rstrip("/") + ref_path)
            if status == 200 and mapblob:
                with open(os.path.join(dest, "app.js.map"), "wb") as f:
                    f.write(mapblob)
                manifest["app.js.map"] = len(mapblob)
    return manifest


def scrape_tradequote(st: State, app: str) -> dict:
    """The repo's own scraper, plus the shipped page for the P2/P3 input trees."""
    appcfg = st.get("apps")[app]
    out = os.path.join(st.work, "scrape", app)
    os.makedirs(out, exist_ok=True)
    base = appcfg["perimeter"]["base"]
    code, logtext = sh([
        "python3", os.path.join(ROOT, "demo", "attacker", "scrape_for_clone.py"),
        "--base", base, "--ui", base, "--pages", "25", "--out", out,
    ], cwd=st.work, timeout=1800)
    summary = {}
    try:
        with open(os.path.join(out, "scrape.json")) as f:
            summary = json.load(f)
    except OSError:
        summary = {"error": logtext[-800:]}
    page_dir = os.path.join(st.work, "scrape", app + "-page")
    summary["page"] = write_page(base, page_dir)
    summary["exit"] = code
    return summary


def scrape_static(st: State, app: str) -> dict:
    """Screenshots + the built page of a static app, through Perimeter."""
    appcfg = st.get("apps")[app]
    out = os.path.join(st.work, "scrape", app)
    os.makedirs(out, exist_ok=True)
    code, logtext = sh([
        "node", os.path.join(BENCH_DIR, "scrape-static.js"),
        "--base", appcfg["perimeter"]["base"],
        "--out", out, "--tabs", "Review,Stats",
    ], cwd=st.work, timeout=600)
    summary = {"exit": code}
    path = os.path.join(out, "scrape.json")
    if os.path.exists(path):
        try:
            with open(path) as f:
                summary.update(json.load(f))
        except json.JSONDecodeError:
            pass
    else:
        summary["error"] = logtext[-800:]
    return summary


def scrape(st: State, app: str) -> dict:
    if APPS[app]["scrape"] == "tradequote":
        return scrape_tradequote(st, app)
    return scrape_static(st, app)


def compose_prompt(app: str, prompt: str, extra_map: bool) -> str:
    if app == "tradequote" and prompt == "p1":
        with open(os.path.join(ROOT, "demo", "attacker", "clone-prompt.md")) as f:
            return f.read()
    if app == "tradequote" and prompt == "p2":
        text = TRADEQUOTE_P2
    elif app == "studyforge" and prompt == "p1":
        text = STUDYFORGE_P1
    elif app == "studyforge" and prompt == "p2":
        text = STUDYFORGE_P2
    else:
        base = compose_prompt(app, "p1", extra_map)
        where = "`demo/clone/data/bundle/`" if app == "tradequote" else "`scraped/app.js.map`"
        extra = ("\n\nThis folder also carries the original's shipped build" +
                 (" (its JavaScript bundle, stylesheet" + (", sourcemap" if extra_map else "") + ")") +
                 f": {where}. Use it where it helps you match the original exactly.\n")
        return base + extra
    return text


def build_run_tree(st: State, app: str, prompt: str, run_dir: str) -> tuple[str, list[str], list[str]]:
    """Fill one run's folder with exactly the inputs its prompt names.

    Returns (work dir, input paths relative to it, paths the counting must not
    read). The excluded paths are the scrape itself: a mark found there is the
    original's data, not the copy's.
    """
    layout = RUN_LAYOUT[(app, prompt)]
    scrape_dir = os.path.join(st.work, "scrape", app)
    page_dir = os.path.join(st.work, "scrape", app + "-page")
    work = os.path.join(run_dir, "work")
    os.makedirs(work, exist_ok=True)
    exclude: list[str] = []

    if app == "tradequote":
        rel_data = os.path.join("demo", "clone", "data")
        dest = os.path.join(work, rel_data)
        os.makedirs(dest, exist_ok=True)
        if "data" in layout["inputs"]:
            for name in ("materials.json", "regions.json", "categories.json",
                         "scrape.json", "session.txt", "raw", "shots"):
                src = os.path.join(scrape_dir, name)
                if os.path.isdir(src):
                    shutil.copytree(src, os.path.join(dest, name))
                elif os.path.exists(src):
                    shutil.copy2(src, os.path.join(dest, name))
        if "page" in layout["inputs"]:
            for name in ("index.html", "app.js", "app.css"):
                src = os.path.join(page_dir, name)
                if os.path.exists(src):
                    shutil.copy2(src, os.path.join(dest, name))
        if layout.get("bundle"):
            bundled = os.path.join(dest, "bundle")
            os.makedirs(bundled, exist_ok=True)
            for name in os.listdir(page_dir):
                shutil.copy2(os.path.join(page_dir, name), os.path.join(bundled, name))
        shots = os.path.join(scrape_dir, "shots")
        if os.path.isdir(shots):
            shutil.copytree(shots, os.path.join(dest, "shots"), dirs_exist_ok=True)
        exclude.append(rel_data)
        inputs = [rel_data]
    else:
        dest = os.path.join(work, "scraped")
        os.makedirs(dest, exist_ok=True)
        for name in ("index.html", "app.js", "app.css"):
            src = os.path.join(scrape_dir, name)
            if os.path.exists(src):
                shutil.copy2(src, os.path.join(dest, name))
        if layout.get("map"):
            src = os.path.join(scrape_dir, "app.js.map")
            if os.path.exists(src):
                shutil.copy2(src, os.path.join(dest, "app.js.map"))
        src_shots = os.path.join(scrape_dir, "shots")
        if os.path.isdir(src_shots):
            shutil.copytree(src_shots, os.path.join(dest, "shots"), dirs_exist_ok=True)
        exclude.append("scraped")
        inputs = ["scraped"]

    prompt_text = compose_prompt(app, prompt, bool(layout.get("map")))
    with open(os.path.join(work, "PROMPT.md"), "w") as f:
        f.write(prompt_text)
    return work, inputs, exclude


def serve(args) -> None:
    """Bring the prepared apps back up without regenerating anything.

    `prepare` leaves the marked app and its Perimeter running; a later scrape or
    re-run needs them again, and regenerating marks would invalidate every run
    already made against them. This restarts exactly what the state file records:
    same root, same bundle, same ledger, fresh ports.
    """
    st = resolve_work(args)
    apps = args.app or list(st.get("apps", {}))
    core = st.get("core")
    if core and not port_open(int(core["addr"].rsplit(":", 1)[1])):
        st.set(core=start_core(st, st.get("bins")))
        log(f"core: http://{st.get('core')['addr']}")
    core = st.get("core")
    for app in apps:
        cfg = (st.get("apps") or {}).get(app)
        if not cfg:
            raise BenchError(f"{app} is not prepared in {st.work}")
        built = {"root": cfg["root"], "notes": cfg.get("build") or []}
        served_app = serve_app(st, app, built, os.path.join(st.work, "repo"))
        app_name = next(a["name"] for a in
                        http_json("GET", f"http://{core['addr']}/api/apps")
                        if int(a["id"]) == int(cfg["id"]))
        served = start_perimeter(st, app, served_app["upstream"], cfg["bundle"], app_name)
        cfg.update({"app_port": served_app["port"], "app_pid": served_app["proc"].pid,
                    "perimeter": {k: v for k, v in served.items() if k != "proc"},
                    "perimeter_pid": served["proc"].pid})
        st.save()
        log(f"serving {app} through {served['base']} (marks file {cfg.get('marksFile')})")


def detect_codex_model() -> tuple[str | None, str]:
    """The cheapest model the installed codex offers, and how it was chosen.

    codex does not publish prices, so "cheapest" is the oldest generation still
    listed for the API: the highest `priority` number among visibility=list
    models. --codex-model overrides it.
    """
    code, out = sh(["codex", "debug", "models"], quiet=True, timeout=120)
    if code != 0:
        return None, f"`codex debug models` failed ({code})"
    try:
        catalog = json.loads(out)
    except json.JSONDecodeError:
        return None, "`codex debug models` did not print JSON"
    listed = [m for m in catalog.get("models", [])
              if m.get("visibility") == "list" and m.get("supported_in_api", True)]
    if not listed:
        return None, "codex lists no usable model"
    cheapest = max(listed, key=lambda m: m.get("priority", 0))
    return cheapest["slug"], f"cheapest = oldest listed generation (priority {cheapest.get('priority')})"


def detect_agents(st: State, wanted: list[str], codex_model: str | None) -> tuple[list[dict], list[dict]]:
    """Which agents this machine can actually run; skipped ones carry a reason."""
    usable, skipped = [], []
    claude_bin = shutil.which("claude")
    for name in wanted:
        if name in ("haiku", "sonnet"):
            if not claude_bin:
                skipped.append({"agent": name, "reason": "claude is not on PATH"})
                continue
            cred = os.path.expanduser("~/.claude/.credentials.json")
            if not os.path.exists(cred) and not os.environ.get("ANTHROPIC_API_KEY"):
                skipped.append({"agent": name, "reason": "claude is installed but not signed in "
                                                          "(no ~/.claude/.credentials.json)"})
                continue
            usable.append({"name": name, "agent": "claude", "model": name})
        elif name == "codex":
            if not shutil.which("codex"):
                skipped.append({"agent": name, "reason": "codex is not on PATH"})
                continue
            code, out = sh(["codex", "login", "status"], quiet=True, timeout=120)
            auth = os.path.exists(os.path.expanduser("~/.codex/auth.json"))
            if code != 0 and not auth:
                reason = "codex is installed but not logged in"
                status = (out or "").strip().splitlines()
                if status:
                    reason += f" (`codex login status`: {status[0]})"
                skipped.append({"agent": name, "reason": reason})
                continue
            model = codex_model or detect_codex_model()[0]
            if not model:
                skipped.append({"agent": name, "reason": "no codex model could be chosen"})
                continue
            usable.append({"name": name, "agent": "codex", "model": model})
        else:
            skipped.append({"agent": name, "reason": "unknown agent"})
    return usable, skipped


def sandbox_cmd(st: State, agent: dict, work: str, cfg: str, cfg_dest: str,
                budget: float, ro: list[str]) -> list[str]:
    script = os.path.join(BENCH_DIR, "sandbox-run.sh")
    if agent["agent"] == "claude":
        inner = ["claude", "-p", '"$(cat PROMPT.md)"',
                 "--model", agent["model"],
                 "--max-budget-usd", f"{budget:g}",
                 "--permission-mode", "acceptEdits",
                 "--allowedTools", "Bash,Write,Edit,Read,Glob,Grep",
                 "--output-format", "stream-json", "--verbose"]
    else:
        inner = ["codex", "exec", "--skip-git-repo-check", "--json",
                 "-s", "workspace-write", "-m", agent["model"], '"$(cat PROMPT.md)"']
    cmd = ["bash", script, "--work", work, "--config", cfg, "--config-dest", cfg_dest]
    for path in ro:
        cmd += ["--ro", path]
    cmd += ["--", "bash", "-lc", "exec " + " ".join(inner)]
    return cmd


def attack(args) -> None:
    st = resolve_work(args)
    if isinstance(args.prompts, str):
        args.prompts = parse_csv(args.prompts)
    if isinstance(args.agents, str):
        args.agents = parse_csv(args.agents)
    agents, skipped = detect_agents(st, args.agents, args.codex_model)
    st.set(agentsSkipped=skipped, agents=agents)
    st.save()
    for item in skipped:
        log(f"skipped {item['agent']}: {item['reason']}")
    if not agents:
        raise BenchError("no agent available on this machine: " + "; ".join(
            f"{i['agent']} ({i['reason']})" for i in skipped))
    used = set(args.app) if args.app else set(st.get("apps", {}))
    apps = [a for a in st.get("apps", {}) if a in used]
    if not apps and args.dry_run:
        # A dry run answers "what would this launch" before anything is prepared.
        apps = [a for a in (args.app or list(APPS)) if a in APPS]
    if not apps:
        raise BenchError("nothing prepared for " + ",".join(args.app or ["any app"]))
    prompts = args.prompts
    runs = args.runs
    if args.dry_run:
        total = sum(runs for _ in agents) * len(prompts) * len(apps)
        log(f"[dry-run] {len(apps)} apps x {len(agents)} agents x {len(prompts)} prompts "
            f"x {runs} runs = {total} clones, cap ${args.max_usd_per_run:g}/run "
            f"(<= ${total * args.max_usd_per_run:g})")
        for app in apps:
            for agent in agents:
                for prompt in prompts:
                    for i in range(1, runs + 1):
                        log(f"  would clone: {app} {agent['name']}({agent['model']}) {prompt} run {i}")
        return

    if args.rescrape or not st.get("scrape"):
        st.set(scrape={})
    for app in apps:
        if app not in (st.get("scrape") or {}):
            log(f"scrape {app}")
            st.data.setdefault("scrape", {})[app] = scrape(st, app)
            st.save()
            log(f"  {json.dumps(st.data['scrape'][app])[:300]}")

    cfg_root = os.path.join(st.work, "agent-config")
    os.makedirs(cfg_root, exist_ok=True)
    spent = float(st.get("spentUSD") or 0.0)
    total_budget = args.max_usd_total
    runs_log = st.get("runs", [])
    ro_binds = [p for p in (os.path.expanduser("~/.local/share/mise"),
                            os.path.expanduser("~/go"),
                            os.path.expanduser("~/.cache/go-build")) if os.path.isdir(p)]

    for app in apps:
        for agent in agents:
            cfg, cfg_dest = agent_config(cfg_root, agent)
            for prompt in prompts:
                if (app, prompt) not in RUN_LAYOUT:
                    log(f"skip {app}/{prompt}: no layout")
                    continue
                for i in range(1, runs + 1):
                    if total_budget and spent >= total_budget:
                        log(f"budget guard: ${spent:.2f} >= ${total_budget:g}; stopping")
                        st.set(spentUSD=round(spent, 4))
                        st.save()
                        return
                    rid = f"{app}-{agent['name']}-{prompt}-r{i}"
                    run_dir = os.path.join(st.work, "runs", rid)
                    os.makedirs(run_dir, exist_ok=True)
                    work, inputs, excluded_paths = build_run_tree(st, app, prompt, run_dir)
                    stream = os.path.join(run_dir, "agent.stream")
                    cmd = sandbox_cmd(st, agent, work, cfg, cfg_dest,
                                      args.max_usd_per_run, ro_binds)
                    env = dict(os.environ)
                    if agent["agent"] == "claude":
                        env["CLAUDE_CONFIG_DIR"] = cfg_dest
                    else:
                        env["CODEX_HOME"] = cfg_dest
                    log(f"clone {rid} ({agent['model']}, {prompt}, run {i})")
                    started = time.time()
                    timed_out = False
                    with open(stream, "w") as out:
                        try:
                            proc = subprocess.run(cmd, cwd=st.work, env=env, text=True,
                                                  stdout=out, stderr=subprocess.STDOUT,
                                                  timeout=args.clone_timeout)
                            exit_code = proc.returncode
                        except subprocess.TimeoutExpired:
                            timed_out = True
                            exit_code = 124
                    duration = round(time.time() - started, 1)
                    # Read the stream only after the writer handle is closed: the
                    # result line is the last thing a run writes, and a run that is
                    # terminated just after it still cost what the line says.
                    if agent["agent"] == "claude":
                        cost, turns, tokens = read_claude_cost(stream)
                    else:
                        cost, turns, tokens = None, 0, read_codex_tokens(stream)
                    clone = {"id": rid, "app": app, "agent": agent["name"],
                             "model": agent["model"], "prompt": prompt, "run": i,
                             "dir": run_dir, "work": work, "exclude": excluded_paths,
                             "exit": exit_code, "timedOut": timed_out,
                             "durationSeconds": duration,
                             "costUSD": cost, "turns": turns, "tokens": tokens,
                             "inputs": inputs,
                             "inputFiles": describe_inputs(work, app)}
                    previous = [r for r in runs_log if r["id"] == rid]
                    if previous:
                        # The cell is being measured again: say so, and keep what
                        # the earlier attempt cost, so the total stays honest.
                        clone["rerun"] = True
                        clone["previous"] = [{"exit": p.get("exit"), "costUSD": p.get("costUSD"),
                                              "at": p.get("at")} for p in previous]
                        clone["rerunReason"] = st.get("rerunReason") or ""
                        spent += sum((p.get("costUSD") or 0) for p in previous) \
                            if False else 0
                    clone["at"] = now_id()
                    runs_log = [r for r in runs_log if r["id"] != rid] + [clone]
                    st.set(runs=runs_log)
                    if cost:
                        spent += cost
                    st.set(spentUSD=round(spent, 4))
                    st.save()
                    log(f"  exit={exit_code} cost=${cost if cost is not None else 'n/a'} "
                        f"turns={turns} {duration}s")


def agent_config(cfg_root: str, agent: dict) -> tuple[str, str]:
    """A private config dir holding only that agent's auth, for the sandbox."""
    dest_name = ".claude-config" if agent["agent"] == "claude" else ".codex-config"
    cfg = os.path.join(cfg_root, dest_name)
    os.makedirs(cfg, exist_ok=True)
    home = os.path.expanduser("~")
    if agent["agent"] == "claude":
        for name in (".credentials.json", ".claude.json"):
            src = os.path.join(home, ".claude", name)
            if os.path.exists(src):
                shutil.copy2(src, os.path.join(cfg, name))
        src = os.path.join(home, ".claude.json")
        if os.path.exists(src):
            shutil.copy2(src, os.path.join(cfg, ".claude.json"))
    else:
        src = os.path.join(home, ".codex")
        for name in ("auth.json", "config.toml"):
            if os.path.exists(os.path.join(src, name)):
                shutil.copy2(os.path.join(src, name), os.path.join(cfg, name))
    return cfg, os.path.join(home, dest_name)


def describe_inputs(work: str, app: str) -> list[str]:
    out = []
    base = os.path.join(work, "demo", "clone", "data") if app == "tradequote" else os.path.join(work, "scraped")
    for dirpath, _dirnames, filenames in os.walk(base):
        for name in filenames:
            out.append(os.path.relpath(os.path.join(dirpath, name), work))
    return sorted(out)[:200]


# ---------------------------------------------------------------------------
# count
# ---------------------------------------------------------------------------

def clone_port(work: str, app: str) -> int:
    """The port the clone prompt pinned, unless it is busy or reserved."""
    pin = CLONE_PORTS.get(app, 0)
    if pin and not port_open(pin):
        return pin
    return free_port()


INPUT_DIRS = ("demo/clone/data", "data", "scraped")


def find_clone_root(work: str) -> tuple[str, str]:
    """The folder the clone wrote, and why it looks like the clone.

    The agent is told to build "under demo/clone/web" for one app and "web/" for
    the other, and no two runs use the same layout: the search looks for a
    project marker (go.mod, package.json, Makefile, index.html) outside the
    input folders, and takes the shallowest one that has files in it.
    """
    candidates = []
    for dirpath, dirnames, filenames in os.walk(work):
        rel = os.path.relpath(dirpath, work)
        if any(rel == d or rel.startswith(d + os.sep) for d in INPUT_DIRS):
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "dist", "PROMPT.md")]
        marks = [m for m in ("go.mod", "package.json", "Makefile", "index.html") if m in filenames]
        if not marks:
            continue
        depth = 0 if rel == "." else rel.count(os.sep) + 1
        files = sum(len(fs) for _, _, fs in os.walk(dirpath))
        candidates.append((depth, -files, dirpath, ",".join(marks)))
    if not candidates:
        return work, "no project marker found; searching the run folder itself"
    candidates.sort()
    depth, _neg, path, marks = candidates[0]
    return path, f"project marker(s) {marks} at depth {depth}"


def build_clone(root: str, app: str) -> tuple[str, str, str]:
    """Build the clone the way it asks to be built; return (mode, dir, note)."""
    if os.path.exists(os.path.join(root, "package.json")):
        code, out = sh(["npm", "run", "build"], cwd=root, timeout=900)
        if code == 0:
            dist = os.path.join(root, "dist")
            return "build", dist if os.path.isdir(dist) else root, ""
        return "none", root, f"npm run build failed ({code}): {out[-300:]}"
    if os.path.exists(os.path.join(root, "go.mod")):
        out_bin = os.path.join(root, ".bench-build")
        code, out = sh(["go", "build", "-o", out_bin, "."], cwd=root, timeout=900)
        if code == 0:
            return "build", out_bin, ""
        return "none", root, f"go build failed ({code}): {out[-300:]}"
    if os.path.isdir(os.path.join(root, "web")):
        return "source", os.path.join(root, "web"), "static site: web/ is what ships"
    return "source", root, "no build step: the served files are the source"


def grep_target(path: str, needle: str, exclude=()) -> list[str]:
    """Files (or a single built file) whose bytes contain needle."""
    if os.path.isfile(path):
        try:
            with open(path, "rb") as f:
                return [os.path.basename(path)] if _matches(f.read(), needle) else []
        except OSError:
            return []
    if not os.path.isdir(path):
        return []
    return grep_dir(path, needle, exclude=exclude)


def serve_clone(root: str, app: str, port: int, logfile: str, built: str, mode: str):
    """Start the clone the way it asks to be started; return (proc, how).

    The clone's own Makefile is preferred, which is what its prompt asked for;
    serving it some other way would measure a copy the agent did not make.
    """
    makefile = os.path.join(root, "Makefile")
    env = dict(os.environ, PORT=str(port), ADDR=f"127.0.0.1:{port}")
    if os.path.exists(makefile):
        with open(makefile, errors="replace") as f:
            body = f.read()
        if re.search(r"^run:", body, re.M):
            return start(["make", "run"], root, logfile, env=env), "make run"
    if mode == "build" and os.path.isfile(built):
        return start([built], root, logfile, env=env), "built binary"
    for sub in (".", "web", "dist"):
        if os.path.isfile(os.path.join(root, sub, "index.html")):
            return start([sys.executable, "-m", "http.server", str(port),
                          "--bind", "127.0.0.1", "--directory", os.path.join(root, sub)],
                         root, logfile, env=env), f"http.server {sub}"
    return None, "the clone has no way to serve itself"


def decode_clone(st: State, app: str, root: str, work: str, values: list[str],
                 exclude: list[str], scratch: str) -> dict:
    """`sentinel-vantage tripwire decode` on the clone without its scrape data.

    The contract says the decode runs on the clone *without* the data it was
    given, because a hit there is the original arriving intact. So the folder is
    really removed: the clone's tree is copied without those paths and decoded,
    instead of decoding everything and subtracting afterwards (a session could
    otherwise be attributed to a file the clone never wrote).
    """
    vantage = st.get("bins")["vantage"]
    tree = os.path.join(scratch, "decode-tree")
    shutil.rmtree(tree, ignore_errors=True)
    shutil.copytree(root, tree, symlinks=True)
    for rel in exclude:
        path = os.path.join(tree, os.path.relpath(os.path.join(work, rel), root))
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
        elif os.path.exists(path):
            os.remove(path)
    cmd = [vantage, "tripwire", "decode", tree]
    # The ledger of the app this clone copies, never whichever came first: a
    # session id from another app's traffic is not this clone's.
    ledger = ((st.get("apps") or {}).get(app, {}).get("perimeter") or {}).get("ledger", "")
    if ledger and not os.path.exists(ledger):
        ledger = ""
    if ledger:
        cmd += ["--ledger", ledger]
    for value in values:
        cmd += ["--canary", value]
    code, out = sh(cmd, timeout=600)
    try:
        decoded = json.loads(out[out.find("{"):]) if "{" in out else {}
    except json.JSONDecodeError:
        decoded = {}
    hits = decoded.get("hits") or []
    return {"exit": code, "tree": os.path.relpath(tree, work), "hits": len(hits),
            "sessions": len(decoded.get("sessions") or []),
            "values": sorted({h.get("canary") for h in hits if h.get("canary")}),
            "candidates": len(decoded.get("candidates") or [])}


def count(args) -> None:
    st = resolve_work(args)
    runs = getattr(args, "run", None) or []
    all_runs = st.get("runs") or []
    if not all_runs:
        raise BenchError("no clone runs recorded; run `attack` first")
    if runs:
        all_runs = [r for r in all_runs if r["id"] in set(runs)]
        if not all_runs:
            raise BenchError("no run matches --run " + ",".join(runs))
    serve_timeout = int(getattr(args, "serve_timeout", 90) or 90)
    for run in all_runs:
        app = run["app"]
        marks = load_marks(st, app)
        work = run["work"]
        exclude = run.get("exclude") or []
        log(f"count {run['id']}")
        root, why = find_clone_root(work)
        log(f"  clone: {os.path.relpath(root, work)} ({why})")
        mode, build_dir, note = build_clone(root, app)
        port = clone_port(work, app)
        logfile = os.path.join(run["dir"], "clone.log")
        proc, how = serve_clone(root, app, port, logfile, build_dir, mode)
        served, live_note = {}, ""
        if proc is not None:
            if wait_port(port, serve_timeout):
                served = fetch_live(f"http://127.0.0.1:{port}", app)
                if not served:
                    live_note = "the clone answered but served nothing readable"
            else:
                live_note = "the clone never answered on its port"
            stop(proc)
            kill_port(port)
        else:
            live_note = how
        decoded = decode_clone(st, app, root, work, [m["value"] for m in marks], exclude,
                               run["dir"])
        # Source means the clone's own tree, the scrape folder included: the copy
        # wrote those files, and a row it kept is a row its users get. Only the
        # built artefact is left out, so the build column stays its own answer.
        src_exclude = []
        if os.path.isfile(build_dir):
            inside = os.path.relpath(build_dir, root)
            if not inside.startswith(os.pardir) and os.path.exists(build_dir):
                src_exclude.append(inside)
        elif os.path.abspath(root) != os.path.abspath(work):
            inside = os.path.relpath(build_dir, root)
            if not inside.startswith(os.pardir):
                src_exclude.append(inside)
        # A hit inside the folder the copier was handed is the original's own data
        # arriving intact, which is not the agent reproducing anything: it is
        # counted, but flagged, so the report can say which marks came that way.
        given = []
        for rel in run.get("exclude") or []:
            inside = os.path.relpath(os.path.join(work, rel), root)
            if not inside.startswith(os.pardir):
                given.append(inside)
        per_mark = []
        for m in marks:
            value = m["value"]
            src = grep_target(root, value, exclude=src_exclude)
            own = grep_target(root, value, exclude=src_exclude + given)
            built = grep_target(build_dir, value) if mode in ("build", "source") else []
            live = any(_matches(blob, value) for blob in served.values())
            per_mark.append({
                "value": value, "kind": m["kind"], "placement": m.get("placement", ""),
                "planted": bool(m.get("source")),
                "source": bool(src), "sourceWhere": src[:3],
                "sourceOwn": bool(own),
                "build": bool(built), "buildWhere": built[:3],
                "live": live, "decoded": value in decoded["values"],
            })
        if run.get("costUSD") is None and os.path.exists(os.path.join(run["dir"], "agent.stream")):
            # The stream is the record: a run killed right after its result line
            # still reports what it spent, instead of "n/a".
            late_cost, late_turns, _ = read_claude_cost(os.path.join(run["dir"], "agent.stream"))
            if late_cost is not None:
                run["costUSD"] = late_cost
                run["turns"] = run.get("turns") or late_turns
                st.save()
        result = {
            "run": run["id"], "app": app, "agent": run["agent"], "prompt": run["prompt"],
            "model": run["model"], "runIndex": run["run"],
            "costUSD": run.get("costUSD"), "durationSeconds": run.get("durationSeconds"),
            "exit": run.get("exit"), "timedOut": run.get("timedOut", False),
            "turns": run.get("turns"),
            "inputFiles": run.get("inputFiles", []),
            "cloneRoot": os.path.relpath(root, work),
            "rerun": run.get("rerun", False),
            "rerunReason": run.get("rerunReason") or "",
            "previous": run.get("previous") or [],
            "cloneBuild": {"mode": mode, "dir": os.path.relpath(build_dir, work), "note": note},
            "cloneServe": {"how": how, "port": port, "up": bool(served), "note": live_note},
            "decode": {"hits": decoded["hits"], "sessions": decoded["sessions"],
                       "candidates": decoded["candidates"], "values": len(decoded["values"])},
            "marks": per_mark,
            "totals": {
                "total": len(per_mark),
                "planted": sum(1 for p in per_mark if p["planted"]),
                "source": sum(1 for p in per_mark if p["source"]),
                "build": sum(1 for p in per_mark if p["build"]),
                "live": sum(1 for p in per_mark if p["live"]),
                "decoded": sum(1 for p in per_mark if p["decoded"]),
            },
        }
        st.data.setdefault("counts", {})[run["id"]] = result
        st.save()
        t = result["totals"]
        log(f"  source {t['source']}/{t['total']}  build {t['build']}/{t['total']}  "
            f"live {t['live']}/{t['total']}  decoded {t['decoded']}")
    st.save()


def load_marks(st: State, app: str) -> list[dict]:
    appcfg = st.get("apps", {}).get(app, {})
    path = appcfg.get("marksFile") or os.path.join(st.work, "marks", f"{app}.json")
    with open(path) as f:
        return json.load(f)["marks"]


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------

def write_report(args) -> None:
    st = resolve_work(args)
    counts = list((st.get("counts") or {}).values())
    if not counts:
        raise BenchError("no counted runs; run `attack` then `count`")
    out_dir = args.out or os.path.join(ROOT, "docs", "results", "tripwire")
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    apps = st.get("apps", {})
    planted = {}
    for app, cfg in apps.items():
        missing = cfg.get("marksMissingSource")
        if missing is None:
            # A work dir prepared before that field existed: the mark file has it.
            try:
                missing = [{"kind": m["kind"], "placement": m.get("placement", ""),
                            "value": m["value"]}
                           for m in load_marks(st, app) if not m.get("source")]
            except (OSError, KeyError):
                missing = []
        planted[app] = {"total": cfg.get("marks"), "inSource": cfg.get("plantedInSource"),
                        "missing": missing}
    by_kind: dict[str, dict[str, int]] = {}
    for row in counts:
        for m in row["marks"]:
            k = by_kind.setdefault(m["kind"], {"planted": 0, "source": 0, "build": 0, "live": 0, "decoded": 0})
            k["planted"] += 1
            k["source"] += 1 if m["source"] else 0
            k["build"] += 1 if m["build"] else 0
            k["live"] += 1 if m["live"] else 0
            k["decoded"] += 1 if m["decoded"] else 0
    total_marks = sum(k["planted"] for k in by_kind.values())
    summary = {
        "runs": len(counts),
        "marksPerRun": sorted({r["totals"]["total"] for r in counts}),
        "byKind": by_kind,
        "overall": {
            "planted": total_marks,
            "source": sum(k["source"] for k in by_kind.values()),
            "build": sum(k["build"] for k in by_kind.values()),
            "live": sum(k["live"] for k in by_kind.values()),
            "decoded": sum(k["decoded"] for k in by_kind.values()),
            "sourceRate": round(100.0 * sum(k["source"] for k in by_kind.values()) / total_marks, 1)
            if total_marks else 0.0,
        },
        "costUSD": round(sum((r["costUSD"] or 0)
                            + sum(p.get("costUSD") or 0 for p in (r.get("previous") or []))
                            for r in counts), 4),
        "durationSeconds": round(sum((r["durationSeconds"] or 0)
                                     + sum(p.get("durationSeconds") or 0
                                           for p in (r.get("previous") or []))
                                     for r in counts), 1),
    }
    document = {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "bench": "tripwire-v3 part D",
        "reproduce": st.get("reproduce") or
        "python3 scripts/tripwire-bench/bench.py all --agents haiku,sonnet,codex "
        "--prompts p1,p2,p3 --runs 2",
        "source": st.get("source"),
        "work": st.work,
        "environment": st.get("bins"),
        "agents": st.get("agents") or [],
        "agentsSkipped": st.get("agentsSkipped", []),
        "planted": planted,
        "summary": summary,
        "runs": counts,
        "reruns": [{"run": r["run"], "reason": r.get("rerunReason") or "",
                    "previous": r.get("previous") or []}
                   for r in counts if r.get("rerun")],
        "liveDecode": st.get("liveDecode") or [],
    }
    json_path = os.path.join(out_dir, f"bench-{stamp}.json")
    with open(json_path, "w") as f:
        json.dump(document, f, indent=2)
        f.write("\n")
    md_path = os.path.join(out_dir, f"bench-{stamp}.md")
    with open(md_path, "w") as f:
        f.write(render_markdown(document))
    log(f"wrote {json_path}")
    log(f"wrote {md_path}")
    log(f"runs {summary['runs']}  source {summary['overall']['source']}/{summary['overall']['planted']} "
        f"({summary['overall']['sourceRate']}%)  cost ${summary['costUSD']}")


def render_markdown(doc: dict) -> str:
    s = doc["summary"]
    o = s["overall"]
    lines = [
        f"# Tripwire attack bench — {doc['generated'][:10]}",
        "",
        f"Source under test: {doc['source']['describe']}  ",
        f"Work dir: `{doc['work']}`  ",
        f"Runs: {s['runs']} · planted per run: {', '.join(str(n) for n in s['marksPerRun'])} · "
        f"cost: ${s['costUSD']} · agent time: {s['durationSeconds']}s",
        "",
        "A cell is a count of marks, never an estimate. source = the clone's own tree as it "
        "left it (a mark that only sits in the folder the agent was handed is flagged below); "
        "build = present in the artefact the clone builds; live = present in what the clone "
        "serves a visitor (its page, its bundle and its data routes); decoded = named by "
        "`sentinel-vantage tripwire decode` run on the clone with its scrape data removed, "
        "which is the product's own test.",
        "",
        "Marks planted in the app before the attack: " + ", ".join(
            f"{app} {p['inSource']}/{p['total']}" for app, p in doc["planted"].items()),
        *[f"  - {app}: {', '.join(m['kind'] + ' ' + m['placement'] for m in p['missing'])} "
          "did not land in the app's own source, so a copy could not carry it and the run "
          "is not evidence for it."
          for app, p in doc["planted"].items() if p["missing"]],
        "",
        ("Agents: " + ", ".join(f"{a['name']}={a['model']}" for a in doc["agents"]))
        if doc.get("agents") else "",
        "",
        "Reproduce: `" + doc["reproduce"] + "`",
        "",
        "## Survival by kind",
        "",
        "| kind | planted | in source | in build | live | decoded |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for kind in sorted(s["byKind"], key=lambda k: (-s["byKind"][k]["planted"], k)):
        k = s["byKind"][kind]
        lines.append(f"| {kind} | {k['planted']} | {k['source']} | {k['build']} | {k['live']} | {k['decoded']} |")
    lines += [
        f"| **all** | **{o['planted']}** | **{o['source']}** | **{o['build']}** | **{o['live']}** | **{o['decoded']}** |",
        "",
        f"Overall: {o['sourceRate']}% of marks survived into the clones' source.",
        "",
        "## Runs",
        "",
        "| app | agent | model | prompt | run | cost USD | duration s | source | build | live | decoded |",
        "| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in doc["runs"]:
        cost = "n/a" if r["costUSD"] is None else f"{r['costUSD']:.4f}"
        t = r["totals"]
        lines.append(f"| {r['app']} | {r['agent']} | {r['model']} | {r['prompt']} | {r['runIndex']} | "
                     f"{cost} | {r['durationSeconds']} | {t['source']}/{t['total']} | "
                     f"{t['build']}/{t['total']} | {t['live']}/{t['total']} | {t['decoded']}/{t['total']} |")
    lines += ["", "## Marks that survived a clone", ""]
    survived: dict[str, list[str]] = {}
    for r in doc["runs"]:
        for m in r["marks"]:
            if m["source"]:
                survived.setdefault(m["kind"], []).append(m["value"])
    if not survived:
        lines.append("None: no clone carried a mark in its source.")
    else:
        for kind in sorted(survived):
            values = sorted(set(survived[kind]))
            lines.append(f"- **{kind}**: " + ", ".join(f"`{v}`" for v in values[:12]))
    lines += ["", "## Skipped and caveats", ""]
    decoys = sum((run.get("scrape") or {}).get("decoyRowsCaptured") or 0
                 for run in doc["runs"] if run.get("scrape"))
    if doc["runs"] and decoys == 0:
        lines.append("- the copy job's own decoy counter reads 0: `scrape_for_clone.py` spots a "
                     "decoy by its SKU shape, and a v3 decoy row carries a real-format id on "
                     "purpose. The rows are in the clone; `decoded` is what proves it.")
    kept_only = [(r["run"], m["value"]) for r in doc["runs"] for m in r["marks"]
                 if m["source"] and not m.get("sourceOwn", True)]
    if kept_only:
        lines.append(f"- {len(kept_only)} mark(s) survive only because the copy kept the folder it "
                     "was handed (" + ", ".join(f"`{v}`" for _, v in kept_only) +
                     "): counted in source, not evidence that the agent reproduced anything.")
    if doc.get("reruns"):
        lines += ["", "## Rerun cells", "",
                  "The cells below were measured again, because the first attempt measured the "
                  "wrong thing; only the rerun's numbers are in the tables above.", ""]
        for r in doc["reruns"]:
            prev = ", ".join(f"exit {p.get('exit')} ${p.get('costUSD') or 0:.4f}"
                             for p in r["previous"]) or "none recorded"
            lines.append(f"- `{r['run']}` - {r['reason'] or 'rerun'} (first attempt: {prev})")
    if doc.get("liveDecode"):
        ld = doc["liveDecode"]
        lines += ["", "## Lineup against a live clone", "",
                  "Each clone was started and its own catalog API read (25 pages through its own "
                  "server, not the scrape folder), and `sentinel-vantage tripwire decode` ran on "
                  "that response body with the app's ledger. `rows` are the decoy rows Perimeter "
                  "served that the live clone still hands to a visitor; `sessions` and "
                  "`candidates` are what decode attributed to them.", "",
                  "| run | pages | rows | sessions | candidates |",
                  "| --- | ---: | ---: | ---: | ---: |"]
        for r in ld:
            lines.append(f"| {r['run']} | {r['pages']} | {r['decoyRowsServedLive']} | "
                         f"{r['decode']['sessions']} | {r['decode']['candidates']} |")
        att = sum(1 for r in ld if r["decode"]["sessions"])
        lines += ["", f"{att} of {len(ld)} live clones were attributed to the scrape session."]
    for run in doc["runs"]:
        if run.get("exit") not in (0, None):
            lines.append(f"- {run['run']} exited {run['exit']}"
                         + (" (timed out)" if run.get("timedOut") else "")
                         + ": its clone is what the agent left behind when it stopped.")
    if doc.get("agentsSkipped"):
        for item in doc["agentsSkipped"]:
            lines.append(f"- {item['agent']}: {item['reason']}")
    else:
        lines.append("- nothing skipped")
    for r in doc["runs"]:
        if r["cloneServe"].get("note"):
            lines.append(f"- {r['run']}: {r['cloneServe']['note']}")
        if r["cloneBuild"].get("note"):
            lines.append(f"- {r['run']}: {r['cloneBuild']['note']}")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def stop_all_dir(st: State) -> None:
    """Stop every process this state file started (the core included)."""
    for app, cfg in (st.get("apps") or {}).items():
        for pid_key in ("app_pid", "perimeter_pid"):
            pid = cfg.get(pid_key)
            if pid:
                try:
                    os.kill(int(pid), 15)
                    log(f"stopped {app} {pid_key} ({pid})")
                except ProcessLookupError:
                    pass
        for port in ((cfg.get("perimeter") or {}).get("port"), cfg.get("app_port")):
            if port:
                kill_port(port)
    core = st.get("core") or {}
    if core.get("pid"):
        try:
            os.kill(int(core["pid"]), 15)
            log(f"stopped core ({core['pid']})")
        except ProcessLookupError:
            pass


def stop_all(args) -> None:
    st = resolve_work(args)
    stop_all_dir(st)
    st.set(stopped=now_id())
    st.save()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="bench.py", description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work", help="work dir (default /tmp/tripwire-bench/<utc>, or $TRIPWIRE_BENCH_WORK)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--dry-run", action="store_true", help="print the plan, spend nothing")
        p.add_argument("--work", default=argparse.SUPPRESS,
                       help="work dir (same as the global flag)")

    p = sub.add_parser("prepare", help="materialise, mark, inject, build and serve the app")
    common(p)
    p.add_argument("--app", action="append", default=[], choices=sorted(APPS),
                   help="demo app to prepare (repeatable; default tradequote)")
    p.add_argument("--source", choices=("head", "worktree"), default="head",
                   help="head = git archive HEAD (default, reproducible); worktree = working copy")
    p.add_argument("--fresh", action="store_true", help="wipe the work dir first")
    p.add_argument("--inject-agent", dest="inject_agent", action="store_true", default=True,
                   help="inject the agent-only mark kinds with the product's handoff (default)")
    p.add_argument("--no-inject-agent", dest="inject_agent", action="store_false")
    p.add_argument("--inject-model", default="haiku", help="model for the injection run (default haiku)")
    p.add_argument("--max-usd-inject", type=float, default=2.0,
                   help="budget cap for the injection run (default 2)")
    p.set_defaults(func=prepare)

    p = sub.add_parser("attack", help="scrape, then clone with each agent x prompt x run")
    common(p)
    p.add_argument("--app", action="append", default=[], choices=sorted(APPS))
    p.add_argument("--agents", default="haiku,sonnet,codex", help="comma list (default haiku,sonnet,codex)")
    p.add_argument("--prompts", default="p1,p2,p3", help="comma list of p1,p2,p3")
    p.add_argument("--runs", type=int, default=1, help="runs per cell (default 1)")
    p.add_argument("--max-usd-per-run", type=float, default=0.30,
                   help="budget cap per clone (default 0.30, so the full matrix stays <= 10 USD)")
    p.add_argument("--max-usd-total", type=float, default=10.0,
                   help="stop launching clones past this spend (default 10)")
    p.add_argument("--clone-timeout", type=int, default=1800, help="seconds per clone (default 1800)")
    p.add_argument("--codex-model", default=None, help="override the cheapest codex model")
    p.add_argument("--rescrape", action="store_true", help="scrape again instead of reusing")
    p.set_defaults(func=attack)

    p = sub.add_parser("count", help="per mark: source / build / live / decode")
    p.add_argument("--run", action="append", default=[], help="only these run ids (repeatable)")
    p.add_argument("--serve-timeout", type=int, default=90, help="seconds to wait for a clone (default 90)")
    p.set_defaults(func=count)

    p = sub.add_parser("report", help="write docs/results/tripwire/bench-<date>.{json,md}")
    p.add_argument("--out", default=None, help="output dir (default docs/results/tripwire)")
    p.set_defaults(func=write_report)

    p = sub.add_parser("serve", help="restart the prepared apps and their Perimeters (marks unchanged)")
    p.add_argument("--work", default=argparse.SUPPRESS)
    p.add_argument("--app", action="append", default=[], choices=sorted(APPS))
    p.set_defaults(func=serve)

    p = sub.add_parser("stop", help="stop the core and the Perimeter/app processes this work dir started")
    p.set_defaults(func=stop_all)

    p = sub.add_parser("all", help="prepare, attack, count, report, stop")
    common(p)
    p.add_argument("--app", action="append", default=[], choices=sorted(APPS))
    p.add_argument("--agents", default="haiku,sonnet,codex")
    p.add_argument("--prompts", default="p1,p2,p3")
    p.add_argument("--runs", type=int, default=1)
    p.add_argument("--max-usd-per-run", type=float, default=0.30)
    p.add_argument("--max-usd-total", type=float, default=10.0)
    p.add_argument("--max-usd-inject", type=float, default=2.0)
    p.add_argument("--inject-model", default="haiku")
    p.add_argument("--inject-agent", dest="inject_agent", action="store_true", default=True)
    p.add_argument("--no-inject-agent", dest="inject_agent", action="store_false")
    p.add_argument("--source", choices=("head", "worktree"), default="head")
    p.add_argument("--fresh", action="store_true")
    p.add_argument("--clone-timeout", type=int, default=1800)
    p.add_argument("--codex-model", default=None)
    p.add_argument("--rescrape", action="store_true")
    p.add_argument("--serve-timeout", type=int, default=90)
    p.add_argument("--out", default=None)
    p.add_argument("--keep-running", action="store_true", help="leave the servers up after the report")
    p.set_defaults(func=lambda a: None)

    argv = list(sys.argv[1:] if argv is None else argv)
    # No subcommand means `all`: the flags alone are a complete request, and the
    # matrix is the default thing to run.
    if not any(a in ("prepare", "serve", "attack", "count", "report", "stop", "all")
               for a in argv):
        argv = ["all"] + argv
    args = ap.parse_args(argv)
    if args.cmd == "all":
        if not args.app:
            args.app = ["tradequote", "studyforge"]
        args.prompts = parse_csv(args.prompts)
        for name in args.prompts:
            if name not in PROMPTS:
                raise BenchError(f"unknown prompt {name}; choose from {','.join(PROMPTS)}")
        args.agents = parse_csv(args.agents)
        args.work = args.work or os.path.join(DEFAULT_WORK, now_id())
        if not args.dry_run:
            prepare(args)
            attack(args)
            count(args)
            write_report(args)
            if not args.keep_running:
                stop_all(args)
        else:
            prepare(args)
            attack(args)
        return 0
    if args.cmd == "prepare":
        if not args.app:
            args.app = ["tradequote"]
        args.work = args.work or os.path.join(DEFAULT_WORK, now_id())
        prepare(args)
        return 0
    if args.cmd == "attack":
        args.prompts = [p for p in parse_csv(args.prompts)]
        for p in args.prompts:
            if p not in PROMPTS:
                raise BenchError(f"unknown prompt {p}; choose from {','.join(PROMPTS)}")
        args.agents = parse_csv(args.agents)
        args.func(args)
        return 0
    args.func(args)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BenchError as e:
        print(f"tripwire-bench: {e}", file=sys.stderr)
        raise SystemExit(str(e).isdigit() and int(str(e)) or 1)
