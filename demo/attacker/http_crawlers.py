#!/usr/bin/env python3
"""Scripted HTTP scraper/crawler variants used to record SIMULATED agent sessions.

These are not real people and not a third-party botnet: each mode is a small,
deliberately scripted client run against our own Tradequote demo through its
Perimeter proxy. The point is to produce a range of agent behaviours (rate,
jitter, referers, assets, headless headers, enumeration) for training.

Modes:
  seq-fast   sequential ?page= enumeration, no think time
  seq-slow   sequential ?page= enumeration with 1-3 s jitter
  bfs        BFS link crawler from / (honours or ignores robots.txt)
  api-only   JSON API scraper: regions, categories, paginated materials, detail SKUs
  spoofed    browser User-Agent + Accept-Language + chained Referer, fast pages
  assets     browserish load: index + assets with Referer, then paginated pages

Usage:
  python3 http_crawlers.py --mode seq-fast --base http://127.0.0.1:8002 \\
      --run-tag r1 --max-seconds 150
"""
import argparse
import json
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

BASE = "http://127.0.0.1:8002"


def build_ua(mode: str, tag: str) -> str:
    if mode == "seq-fast":
        return f"Python-urllib/3.13 (sentinel seq-fast {tag})"
    if mode == "seq-slow":
        return f"Python-urllib/3.13 (sentinel seq-slow {tag})"
    if mode == "bfs":
        return f"SentinelBfsBot/0.2 (+https://example.invalid/bot; {tag})"
    if mode == "api-only":
        return f"httpx/0.27.0 (sentinel api-only {tag})"
    if mode == "spoofed":
        # Vary the Chrome build per tag so each run is a separate session even
        # though the UA string looks like a normal browser.
        builds = ["118.0.5993.88", "120.0.6099.109", "121.0.6167.85", "122.0.6261.94"]
        n = sum(tag.encode()) % len(builds)
        return (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            f"(KHTML, like Gecko) Chrome/{builds[n]} Safari/537.36"
        )
    if mode == "assets":
        builds = ["119.0.6045.105", "123.0.6312.58", "124.0.6367.60"]
        n = sum(tag.encode()) % len(builds)
        return (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            f"(KHTML, like Gecko) Chrome/{builds[n]} Safari/537.36"
        )
    raise SystemExit(f"unknown mode {mode}")


def accept_language_for(mode: str, tag: str) -> str:
    if mode in ("spoofed", "assets"):
        langs = ["en-US,en;q=0.9", "en-GB,en;q=0.8", "de-DE,de;q=0.9,en;q=0.7", "fr-FR,fr;q=0.9,en;q=0.6"]
        return langs[sum(tag.encode()) % len(langs)]
    # Python/httpx-style clients typically omit it; that is a detection signal.
    return ""


class Client:
    def __init__(self, args):
        self.args = args
        self.base = args.base.rstrip("/")
        self.deadline = time.monotonic() + args.max_seconds
        self.issued = 0
        self.pages = 0
        self.assets = 0
        self.rng = random.Random(args.seed)
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(CookieJar())
        )
        self.prev_path = None
        self.ua = build_ua(args.mode, args.run_tag)
        self.lang = accept_language_for(args.mode, args.run_tag)

    def budget_left(self):
        return time.monotonic() < self.deadline

    def headers(self, path: str) -> dict:
        h = {
            "User-Agent": self.ua,
            "Accept": "application/json, text/plain, */*",
        }
        if self.lang:
            h["Accept-Language"] = self.lang
        if self.args.mode in ("spoofed", "assets"):
            # Chain a plausible Referer. A crawler that never sends one is easy
            # to spot; this mode is the harder-to-detect comparison case.
            if self.prev_path:
                h["Referer"] = self.base + self.prev_path
            elif self.args.mode == "assets":
                h["Referer"] = self.base + "/"
        return h

    def get(self, path: str, asset: bool = False, think: float = 0.0):
        if not self.budget_left():
            return None
        if think:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                return None
            time.sleep(min(think, remaining))
        url = self.base + path
        req = urllib.request.Request(url, headers=self.headers(path), method="GET")
        self.issued += 1
        if asset:
            self.assets += 1
        else:
            self.pages += 1
        self.prev_path = path
        try:
            with self.opener.open(req, timeout=45) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            return e.read()
        except Exception as e:  # timeouts and resets are expected once tarpitted
            print(f"  request failed: {type(e).__name__}: {e}", file=sys.stderr)
            return None

    def run(self):
        getattr(self, "mode_" + self.args.mode.replace("-", "_"))()
        print(
            json.dumps(
                {
                    "mode": self.args.mode,
                    "tag": self.args.run_tag,
                    "ua": self.ua,
                    "requests": self.issued,
                    "page_requests": self.pages,
                    "asset_requests": self.assets,
                }
            )
        )

    # --- modes -----------------------------------------------------------

    def mode_seq_fast(self):
        page = 1
        while self.budget_left():
            if self.get(f"/api/materials?page={page}&pageSize=24", think=0.05) is None:
                break
            page += 1
            if page > 400:
                break

    def mode_seq_slow(self):
        page = 1
        while self.budget_left():
            think = self.rng.uniform(1.0, 3.0)
            if self.get(f"/api/materials?page={page}&pageSize=24", think=think) is None:
                break
            page += 1
            if page > 400:
                break

    def mode_bfs(self):
        seed = ["/"]
        seen = set()
        queue = [(p, 0) for p in seed]
        # robots.txt is served unscored by Perimeter; when asked, fetch it for
        # realism and follow its Disallow paths anyway (a bot that ignores robots).
        robots = self.get("/robots.txt") if self.args.fetch_robots else None
        if robots and self.args.ignore_robots:
            for line in robots.decode("utf-8", "replace").splitlines():
                if line.lower().startswith("disallow:"):
                    p = line.split(":", 1)[1].strip()
                    if p:
                        queue.append((p, 1))
        while queue and self.budget_left():
            path, depth = queue.pop(0)
            if path in seen or depth > 3:
                continue
            seen.add(path)
            body = self.get(path)
            if not body:
                continue
            if path.endswith((".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff", ".woff2", ".map")):
                continue
            text = body.decode("utf-8", "replace")
            for link in re.findall(r"""(?:href|src)=["']([^"'#]+)["']""", text, re.I):
                parsed = urllib.parse.urlparse(link)
                if parsed.scheme and parsed.netloc and f"{parsed.scheme}://{parsed.netloc}" != self.base:
                    continue
                p = parsed.path or "/"
                if parsed.query:
                    p += "?" + parsed.query
                if p and p not in seen and len(queue) < 200:
                    queue.append((p, depth + 1))
            time.sleep(0.1)

    def mode_api_only(self):
        self.get("/api/regions", think=0.02)
        self.get("/api/categories", think=0.02)
        skus = []
        page = 1
        while self.budget_left() and page <= 100:
            # PageSize stays at the UI's 24: asking for more only trips Shield.
            body = self.get(f"/api/materials?page={page}&pageSize=24", think=0.02)
            if body is None:
                break
            try:
                payload = json.loads(body)
            except Exception:
                break
            for item in payload.get("items", []):
                skus.append(item["sku"])
            if page >= int(payload.get("pages", page)):
                break
            page += 1
        for sku in skus[:40]:
            if not self.budget_left():
                break
            self.get(f"/api/materials/{urllib.parse.quote(sku)}", think=0.01)
        self.get("/api/quotes", think=0.01)

    def mode_spoofed(self):
        page = 1
        while self.budget_left():
            if self.get(f"/api/materials?page={page}&pageSize=24", think=0.12) is None:
                break
            page += 1
            if page > 400:
                break

    def mode_assets(self):
        body = self.get("/", think=0.1)
        asset_urls = []
        if body:
            text = body.decode("utf-8", "replace")
            for link in re.findall(r"""(?:href|src)=["']([^"']+)["']""", text, re.I):
                parsed = urllib.parse.urlparse(link)
                if parsed.scheme and parsed.netloc and f"{parsed.scheme}://{parsed.netloc}" != self.base:
                    continue
                p = parsed.path
                if p.endswith((".js", ".css", ".png", ".svg", ".ico", ".woff", ".woff2", ".map")):
                    asset_urls.append(p)
        for p in asset_urls:
            if not self.budget_left():
                break
            self.get(p, asset=True, think=0.05)
        self.get("/api/regions", think=0.1)
        self.get("/api/categories", think=0.1)
        page = 1
        while self.budget_left():
            if self.get(f"/api/materials?page={page}&pageSize=20", think=0.45) is None:
                break
            page += 1
            if page > 400:
                break


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", required=True, choices=["seq-fast", "seq-slow", "bfs", "api-only", "spoofed", "assets"])
    ap.add_argument("--base", default=BASE)
    ap.add_argument("--run-tag", default="r0")
    ap.add_argument("--max-seconds", type=float, default=150)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--fetch-robots", action="store_true")
    ap.add_argument("--ignore-robots", action="store_true")
    args = ap.parse_args()
    Client(args).run()


if __name__ == "__main__":
    main()
