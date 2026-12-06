# Vouch, identity and trust — five candidates

**Date:** 2026-12-06 · **Author:** research subagent · **Status:** proposal, no code changed

The brief: what can a verified-client tier *become*, and what should we do about identity, consent and
licensing that the existing pieces make cheap? This note assumes Vouch is already built (passkey
enrolment, `vch1` Ed25519 token, `snt_vouch` cookie, `vouch.pub.pem` published beside the key) and
asks what to build *on top* of it, without repeating the five candidates already proposed elsewhere
(Mark Survival Funnel, Consent Ledger, Trap Lab, Mark Watch, Licence Desk).

Method: read the current code (`internal/vouch`, `internal/overclock`, `internal/witness`,
`internal/perimeter`, `internal/store`), then searched 2025–2026 standards, vendor docs and
measurements. Sources are numbered at the end and every claim below is cited.

---

## 0. What the verified tier already gives us

Only the primitives a new feature can reuse, and the gaps that constrain the design:

| Primitive | What it actually provides | Gap a feature must respect |
|---|---|---|
| Vouch token | `vch1.<payload>.<sig>`, Ed25519 over `{user,tier,session,exp}`, 15-minute TTL | No audience, no actor, no scope, no revocation list; the cookie is a bearer token |
| Vouch key | `~/.local/share/sentinel/vouch.key` (0600) + `vouch.pub.pem` (0644) | One key per machine; rotation is not defined |
| Vouch RP | RP ID `localhost`, origins `:8080` and `:8000`, credentials in memory | Restart forgets enrolments; only same-host reuse works |
| Overclock | `ovc1` token, plans/expiry, one embedded public key in Vantage, offline verify | No `kid`, no key set, no revocation, no rotation handover |
| Witness | Folder/URL digest, RFC 3161 token, Rekor entry, Ed25519 key | Proves a snapshot, not the running build; no device signal |
| Perimeter | Per-session window, ladder, event stream, one gated route | Verifies an HMAC cookie, not Vouch; events not persisted by default |
| Store | SQLite: apps, findings, sessions, events, canaries, witness, licences | `licences` exists but Vouch credentials are memory-only |

Two consequences shape everything below. First, the strongest new features are **claims about a
client that are already signed**, not new detection. Second, any design that needs a central service
or a network effect is out of scope for a two-person hackathon, however good it looks in a deck.

---

## 1. What 2025–2026 already establishes

One line per finding, all cited:

1. **Passkeys are mainstream, enterprise adoption is not finished.** FIDO's *State of Passkeys 2026*
   (May 2026) estimates 5 billion passkeys, 75% of people have enabled one, 68% of organisations are
   deploying them — while 57% still rely on a phishable primary sign-in [1].
2. **Usage, not just enrolment, is rising.** FIDO's Passkey Index 2026 puts passkeys at 36% of
   successful sign-ins, up from 26% in 2025 [2].
3. **One passkey can now legitimately span several domains.** WebAuthn Related Origin Requests are
   supported in Chrome and Safari (Firefox was still considering them in January 2026) and are
   declared through `/.well-known/webauthn` [3].
4. **RFC 9421 gives HTTP requests a standard signature format.** HTTP Message Signatures (Feb 2024)
   sign selected components of a request or response, including derived components such as
   `@authority` [4].
5. **Web Bot Auth is the agent-identity profile of RFC 9421.** Bots publish an Ed25519 key at
   `/.well-known/http-message-signatures-directory` and send `Signature-Agent`, `Signature-Input`
   and `Signature` headers; Cloudflare treats a valid signature as a verified-bot signal [5].
6. **The agentic web is now the majority of traffic.** Cloudflare reports more than half of traffic
   reaching its customers' sites is automated, >500 billion verified bot requests a week, and the
   declared AI-training share of crawler requests rising from 22% (spring 2025) to 52% (June 2026) [6].
7. **But signed agents are barely deployed at the origin.** An October 2026 HTTP Archive study found
   89 of 772,412 top-1M homepages (0.012%) publishing a Web Bot Auth key directory — a proxy for
   signed-agent adoption, with the caveat that key directories belong on bot operators' domains, not
   ordinary sites — and 87.6% of those run on Cloudflare [7].
8. **RSL 1.0 is a licensing vocabulary, not an enforcement mechanism.** Published 10 December 2025,
   endorsed by 1,500+ organisations, it extends robots.txt with machine-readable use and payment
   terms [8].
9. **C2PA is maturing for media, and only media.** Content Credentials 2.3 arrived in its five-year
   anniversary year; a manifest records origin and edits as a signed claim that a compatible reader
   must check, not a statement of truth [9].
10. **Agent passport work exists but is draft-stage.** The IETF APS draft (May 2026) specifies
    Ed25519 passports, delegation chains that can only narrow, cascade revocation, key rotation with
    identity continuity, and signed receipts [10].
11. **Business-context passports and a one-call revocation check are being specified now.**
    ServiceNow's AI Passport draft pairs a signed document with `GET /revocation`, cached briefly,
    and states the default plainly: "unable to ask means deny" [11].
12. **Agent passport issuance has its own industry profile.** Passport Alliance's APIS v2.1 covers
    issuer-verifiable credentials, delegation and trust-tier signalling [12].
13. **Governments now treat agent identity as infrastructure.** NIST's CAISI launched the AI Agent
    Standards Initiative on 17 February 2026, alongside an NCCoE concept paper on software and AI
    agent identity and authorization [13].
14. **Delegation, not impersonation, is the OAuth answer.** RFC 8693 token exchange keeps the actor
    distinct from the subject; the OAuth WG rechartered in June 2026 with agents acting on behalf of
    users explicitly in scope [14][15].
15. **Consent receipts have a standard information structure.** ISO/IEC TS 27560:2023 defines consent
    records and receipts (what was consented to, when, under what conditions) [16].
16. **Desktop attestation is arriving, unevenly.** Apple's App Attest now runs on macOS 27 for Mac
    apps (WWDC26), after years as an iOS-only service; there is no portable Linux equivalent [17].

**What this means for Sentinel.** The standards are real but young: no IETF-ratified agent-identity
standard (Web Bot Auth and APS are drafts), a tiny measurable install base for signed agents, and
licensing languages that express terms without enforcing them. That argues for features that are
**narrow, local and provable now** — extending Vouch's signed claims — rather than claiming compliance
with a draft. It also argues against building a global registry or a C2PA-for-apps story; those are
the two ideas rejected at the end.

---

## 2. Five candidates

Effort legend: **S** = 1–2 half-days, **M** = 3–4, **L** = 5–6 for one person, including the smallest
UI and a test. The numbers in the demo column are *targets for one run*, not measured results; the UI
may only render values the run produced.

| Feature | What it does (one sentence) | Why viable here (existing primitive reused) | Effort | Demo value (20s) | Main risk or honest limit |
|---|---|---|---|---|---|
| **1. Delegation Pass (human-authorised bot)** | A passkey-verified user mints a short-lived, one-scope, audience-bound signed token for a named non-human client; Tradequote and Perimeter accept it and attribute every request to the human who approved it. | `internal/vouch` already signs and verifies Ed25519 claims and publishes `vouch.pub.pem`; add a `vdl1` token kind with `{delegator, actor, scope, aud, exp, id}` and reuse `Sign/Verify`; Perimeter already sees every request and logs a session; one SQLite row makes revoke instant. No new crypto, no new browser flow beyond one approval button. | M | `curl` export → 403; passkey tap "authorise ci-builder, 2 min"; same `curl` → 200 and a log line `delegated_by=ada actor=ci-builder`; click **Revoke** → 403 in <1 s. On screen: 1 approval, 1 scope, 0 passwords, revocation 0.3 s. | It is a bearer token: anyone who copies it can use it until `exp` or revoke — mitigate with a 2-minute TTL, a single method+path scope, an audience, and instant revoke. It proves a human authorised a *name*, not that the bot's code is unmodified (that is #5). It tracks nobody: no device data, no behaviour, only the delegation record. |
| **2. One Passkey, Whole Suite (Vouch SSO)** | One Tradequote enrolment is accepted by every Sentinel app and by Vantage on the same host, because the token now carries an explicit audience list and each verifier checks its own name. | Same Vouch key and public key; add `aud []string` to the claims and a ~20-line verifier per app. StudyForge and Vantage already run on localhost, where cookies ignore ports and the RP ID is `localhost` for every port. Tradequote stays the issuer; the other apps are verifiers, so no shared credential store is needed. | S | Enrol once in Tradequote → open StudyForge (`:5174`) → badge already reads "verified as ada", 0 prompts; then present a Tradequote-only token → StudyForge 403, re-mint with both audiences → 200. On screen: 1 enrolment, 2 apps, 0 extra prompts, 2 audiences. | Only same registrable domain. The localhost cookie sharing is a demo property, not a production SSO design: cross-site reuse needs WebAuthn Related Origin Requests plus `/.well-known/webauthn` (Chrome/Safari; Firefox pending) and careful cookie scoping. Audience checks stop accidental replay to an unrelated verifier; they do not create trust between different owners. |
| **3. Rotation Rail (licence key handover + revocation)** | Rotates an Overclock signing key with a signed old→new handover and a short-TTL signed revocation list, so licences issued before rotation keep verifying while a cancelled one stops. | `internal/overclock` already has `ovc1.Issue/Verify` and an embedded public key; add a `kid` and a signed key chain, make Vantage verify "chain, then token", reuse the witness key style, and use the existing `licences` table (or a file) for revocations. The happy path stays offline. | M | A K1 licence verifies; rotate to K2 with an overlap window; the same K1 licence still verifies offline and a K2 licence verifies; revoke one licence, refresh → "revoked"; pull the network → still verifies but shows "revocation unchecked 3 d". On screen: 3/3 pre-rotation licences still valid, 1 revoked, 0 reissues. | Offline revocation is a freshness trade-off, not a solved problem: choose and *show* the policy (deny-if-stale vs grace). Rotation cannot rescue a key compromised before the handover — pre-rotation tokens must be treated as suspect. The chain is only as trusted as the root shipped in the binary, and a revocation fetch reveals that the app checked (publish hashed licence IDs, not raw ones). |
| **4. Vouch Receipt (consent you can export)** | At enrolment the tier issues a signed, human-readable receipt of exactly what it stores and what it never collects, exportable as JSON mapped to ISO/IEC TS 27560 and revocable in one click. | Vouch already holds the only data (display name, credential public key, last login), its Ed25519 key signs, and the store can persist the receipt; `witness.Digest` gives a content address. Generate the field list from the same struct the code writes, and pin it with a test so the receipt cannot drift from reality. | S | Enrol → receipt card "stored: display name, passkey public key, last login — **3 fields**; never: pages visited, IP history, device fingerprint — **0 behavioural signals**"; click **Revoke** → credential deleted, the old cookie gets 403, receipt shows `revoked_at`; export and verify offline. | It is our own attestation, not an audit: ISO 27560 defines the information structure, not the truth of it. Normal server access logs sit outside the receipt and must be named. No third party checks it; the value is that the claim is specific, signed and tested against the schema. |
| **5. Posture Passport (signed desktop self-report)** | A desktop demo app signs three local facts — the binary hash matches the witnessed build, no debugger is attached, and how many loaded images are unsigned — and sends only that signed verdict, so a gated endpoint can require a known build without any telemetry. | Witness already hashes files; Vouch/Overclock already sign and verify Ed25519 claims; Perimeter already gates one route; the desktop harness is a small Go binary. The payload is three booleans plus one hash: no process names, paths, screens or keystrokes leave the machine. | M | Launch the app → "build hash matches witness; debugger: no; unsigned images: 0" green, gated call 200; attach `lldb` → amber "debugger attached", call 403; the verifier prints the statement and shows it contains 3 signals + 1 hash. On screen: 3 signals, 0 personal fields, 1 signature. | Self-attestation, not remote attestation: a patched binary can lie. Stronger anchors exist on Apple platforms (App Attest on macOS 27, codesign/hardened runtime) but not portably, and Linux has no equivalent. Call it "this build reports", never "this machine is clean"; keep it opt-in; it cannot prove a human is present. |

---

## 3. Ranking

Scores are 0–10 and deliberately coarse; product = demo × viability.

| Rank | Feature | Demo | Viability | Product | One-line reason |
|---|---|---|---|---|---|
| **1** | Delegation Pass | 9 | 8 | **72** | Turns "verified person" into authority that can be granted, narrowed and withdrawn — the actual 2026 question. |
| **2** | One Passkey, Whole Suite | 7 | 10 | **70** | Nearly free and makes the tier feel like infrastructure; most of it is already true on localhost. |
| **3** | Rotation Rail | 6 | 9 | **54** | Least flashy, most defensible: every offline licence product eventually faces key compromise. |
| **4** | Vouch Receipt | 5 | 10 | **50** | One half-day and answers the privacy question a judge will ask about passkeys; no big visual moment. |
| **5** | Posture Passport | 8 | 5 | **40** | Best 20 seconds, weakest claim; build only with the self-report label on screen. |

**Why #1 wins.** Delegation is the only candidate that changes what the verified tier *is*. Today
Vouch answers "is a person with a passkey here?"; the 2026 problem is "a piece of software is acting
for a person — who authorised it, for what, and can they take it back?" That question is exactly
where the standards are heading (RFC 8693 delegation, APS's monotone authority narrowing, ServiceNow's
revocation check) but none of them ships a small, local, demonstrable implementation [10][11][14].
It reuses everything we already have: Vouch proves the human, the same Ed25519 key signs the
delegation, Perimeter already sees every request, one SQLite row makes revoke immediate. The demo is
deterministic and measurable — 403 → tap → 200 → revoke → 403, with a revocation latency and a
scope-violation count from a real test, not a slide. It also sets up #2 (the same token format can
carry audiences) and does not track anyone: no device fingerprint, no behaviour, just a signed
statement naming a delegator and an actor. #2 is cheaper and nearly as strong; it loses only because
"the cookie is shared across localhost ports" is a property we already get for free, so the new
capability is smaller.

Why the others sit where they do:

- **#2** is the best value per half-day and the natural story ("enrol once, the suite knows you").
  It should be built alongside #1 if there is time, but it is mostly making an existing property
  intentional and safe rather than adding a new trust primitive.
- **#3** is the feature a paying customer would renew for, because it protects licences they already
  hold. It loses on demo value: key rotation is a terminal, not a moment.
- **#4** is the honest answer to "what does the passkey give you access to, and what do you store?"
  It should be built even if it is not ranked first; it is one card and one endpoint, and it keeps
  the demo defensible under privacy questions.
- **#5** is the most impressive 20 seconds and the least defensible claim. If it is built, the amber
  state and the words "signed self-report" must be part of the demo, not a footnote.

---

## 4. How each would be measured

The rule from the sibling note applies: the UI renders only values the run produced, with `n`, a
timestamp and the tool versions.

- **Delegation Pass:** log delegation id, delegator, actor, scope, audience, issued/exp and revoke
  time. Test asserts a token scoped to `/api/materials/export` is still 403 on a second route, and
  that revoke takes effect on the next request. Report p50/p95 revoke-to-403 from the gateway log,
  tokens outstanding, and scope violations blocked. Never report "0 unauthorised requests" without
  the denominator.
- **One Passkey, Whole Suite:** count enrolments and prompts per app in one scripted run; test that a
  mismatched audience is rejected; show the `aud` value in the token. Report `1 enrolment / 2 apps /
  0 extra prompts` only if the script observed them.
- **Rotation Rail:** fixture with three pre-rotation tokens; test `3/3` still verify after the
  handover; test a revoked token fails after refresh and that the offline UI shows the age of the
  last check. Report overlap window and revocation propagation, not "secure".
- **Vouch Receipt:** a test pins the stored-field set and fails if the schema grows without the
  receipt changing; CI diffs the receipt against the actual columns. Report stored fields, behavioural
  fields (zero), and revoke-to-403. Name the access logs the receipt does not cover.
- **Posture Passport:** run the harness with the debug flag off and on; assert the payload contains
  exactly the four documented fields and no names or paths. Report the signals and the false-accept
  caveat; there is no honest way to measure "this machine is clean" from inside the machine.

---

## 5. Two ideas I rejected

**Rejected: a global agent reputation registry / public agent-passport issuer.** It sounds like the
natural next step after Vouch, but it needs a network effect, a trusted root, and a place to
accumulate cross-site behaviour about agents — tracking by another name, which the anti-goals forbid.
The 2026 evidence is also against a hackathon version: agent identity standards are drafts [10][11],
and only 89 of 772,412 top-1M homepages publish a Web Bot Auth key directory (0.012%) [7], so a
registry we launched would contain our own test agents and prove nothing. ServiceNow and Cloudflare
are already building the "big registry" position with real distribution; our honest niche is the
local verifier, not the global authority.
**Rejected: C2PA Content Credentials for the app bundle.** It is tempting because "provenance" is the
word of the year, but C2PA is designed for media assets and signed manifests that a viewer checks
[9]. No browser or CDN validates a C2PA manifest for HTML, JS or JSON, and a reverse proxy can strip
the header; the result would be a second, weaker Witness. Witness already gives a content digest with
an RFC 3161 timestamp and a Rekor entry, which is the right shape for "what this app was". If we want
provenance for served code, improve Witness's continuity (the sibling note's Mark Watch), not the
container format.

Also considered and deliberately not picked: a DID/Verifiable-Credential agent passport (key
management and verifier UX too heavy for the remaining days, and no verifier ecosystem), an
"incident dossier for a lawyer" (it is a natural extension of Consent Ledger and should be built
there, not as a sixth feature), and passive human verification / behavioural biometrics (tracks
people, violates the anti-goals, and would mislabel customers).

---

## 6. Sources

1. FIDO Alliance, *FIDO Alliance Reports Accelerating Global Passkey Adoption on World Passkey Day 2026*, 7 May 2026. <https://fidoalliance.org/fido-alliance-reports-accelerating-global-passkey-adoption-on-world-passkey-day-2026>
2. FIDO Alliance, *Passkey Index 2026*. <https://fidoalliance.org/passkey-index-2026>
3. Chrome for Developers, *Introducing hints, Related Origin Requests and JSON serialization for WebAuthn in Chrome*; web.dev, *Allow passkey reuse across your sites with Related Origin Requests* (Chrome/Safari; Firefox considering, Jan 2026). <https://developer.chrome.com/blog/passkeys-updates-chrome-129> · <https://web.dev/articles/webauthn-related-origin-requests>
4. IETF, *RFC 9421: HTTP Message Signatures*, February 2024. <https://www.rfc-editor.org/rfc/rfc9421>
5. Cloudflare, *Web Bot Auth* (docs, updated Oct 2026); IETF drafts `draft-meunier-http-message-signatures-directory-03` and `draft-meunier-web-bot-auth-architecture-02`. <https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth>
6. Cloudflare, *The Internet has a second audience*, 30 September 2026. <https://blog.cloudflare.com/agentic-web>
7. K. Grenyo, *Web Bot Auth Keys: 0.01% of Top Sites Publish Them*, AI Search Optimization, October 2026 (HTTP Archive top-1M crawl). <https://aisearchoptimization.net/resources/data-studies/web-bot-auth-key-directory-adoption>
8. RSL Collective, *RSL AI Licensing 1.0 Now an Official Industry Standard*, 10 December 2025. <https://rslstandard.org/press/rsl-1-specification-2025>
9. C2PA, *C2PA Turns Five, Launches Content Credentials 2.3*, 2026; *Content Credentials* specification 2.5. <https://c2pa.ai/news/five-years> · <https://spec.c2pa.org/specifications/specifications/2.5/specs/ContentCredentials.html>
10. T. Pidlisnyi, *Agent Passport System (APS)*, IETF draft-pidlisnyi-aps-01, 14 May 2026. <https://ietf.org/archive/id/draft-pidlisnyi-aps-01.html>
11. ServiceNow, *AI Passport* (Passport v1 + Revocation Check v1), 2026. <https://github.com/ServiceNow/ai-passport>
12. Passport Alliance, *APIS v2.1 Agent Passport Issuance Standard*. <https://passportalliance.org/standard>
13. NIST CAISI, *Announcing the AI Agent Standards Initiative*, 17 February 2026; NCCoE, *Accelerating the Adoption of Software and AI Agent Identity and Authorization*, 5 February 2026. <https://www.nist.gov/news-events/news/2026/02/announcing-ai-agent-standards-initiative-interoperable-and-secure> · <https://csrc.nist.gov/pubs/other/2026/02/05/accelerating-the-adoption-of-software-and-ai-agent/ipd>
14. IETF, *RFC 8693: OAuth 2.0 Token Exchange*, January 2020. <https://www.rfc-editor.org/rfc/rfc8693>
15. IETF, *Credential Delegation Protocol for AI Agents in Multi-System Environments* (draft-sweeney-wimse-credential-delegation), 2026 — records the OAuth WG recharter of June 2026. <https://datatracker.ietf.org/doc/draft-sweeney-wimse-credential-delegation/>
16. ISO/IEC, *ISO/IEC TS 27560:2023 — Privacy technologies — Consent record information structure*. <https://www.iso.org/standard/80392.html>
17. Apple, *Secure your apps with App Attest*, WWDC26 (App Attest supported on macOS 27). <https://developer.apple.com/videos/play/wwdc2026/201>
