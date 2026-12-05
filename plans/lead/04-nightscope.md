# L4 — Nightscope (clone radar)

**Owner:** Lead · **When:** Day 2, 13:00–17:00 · **Branch:** `lead/nightscope` · **Depends on:** L2, L3 · **Runs in:** Nucleus

## Why it matters
Nobody watches the internet for copies of their app by hand. Nightscope does it on a schedule and tells you the moment a Tripwire mark shows up somewhere.

## Steps
- [ ] Scheduler in Nucleus: per app every 6h, plus "Run now".
- [ ] Sources: GitHub code search for canary strings (token in env), iTunes Search API by app name/keywords, a web search API if a free key exists. No logins, respect robots.txt.
- [ ] Hits → stored, shown in Vantage, sent to a webhook URL (Discord/Slack).
- [ ] Each hit has "Open in Lineup".

## Pass test
Push a canary to a throwaway public GitHub repo → one Nightscope run finds it, shows it in Vantage and posts to a test Discord webhook.

## Notes
