# Lineup, end to end: what copy cases require, channel by channel

Research date: 2026-12-09. Read-only on product code. No git writes. The only local runs were read-only GETs to the running core on `127.0.0.1:7710` and an export of an existing report to a temporary directory (cleaned up afterwards).
Every repo claim has `file:line` (or the command output that produced it); every web claim has a link. Inferences are marked `[INFERENCE]`. **This is research, not legal advice.**

---

## 0. The short answer

Lineup already has the hard part of the product: it captures two apps side by side, measures screenshots and structure, decodes Tripwire marks, pins a Witness bundle, and builds an evidence zip; the repo also has a separate, signed evidence pack. What Lineup does **not** have is the last mile: a report a non-lawyer can understand, a notice targeted at the actor who can actually remove the copy, and evidence a host or a court will accept without asking "where did this come from?".

Five findings drive every recommendation below.

1. **The user's screen is technically consistent and product-wise misleading.** The three reports for `http://127.0.0.1:8090` are app `Tradequote` (id 1), created 2026-12-06 13:05–13:07, all with 0 hits and ~48% similarity. Report id 3's own screenshots are near-identical: pHash distances `2, 2, 4, 6` on the four comparable steps, with only `Settings` at `64` (no capture). The accessibility-tree overlap is 21%. The blended verdict is 48%, below the 75% "copied" threshold, so the UI says **"No copying found"** ([`Lineup.tsx:942`](../../../cmd/sentinel-vantage/frontend/src/screens/Lineup.tsx), threshold in [`lineup.go:473`](../../../internal/lineup/lineup.go)). The strongest evidence in the report is the screenshots, and the headline hides it.
2. **The evidence pack then drafts a DMCA notice that argues against itself.** For report id 3 the pack contains six files; `notice-dmca.md` says "No Tripwire mark was found; the claim rests on the comparison below" and "Overall similarity 48%; Sentinel's verdict: no copying found." Sending that notice would be a self-inflicted 17 U.S.C. §512(f) problem. The pack builder is honest; the product decision to generate a takedown draft from a "not copied" verdict is not.
3. **The 0 hits are historical, not a clean bill of health.** The reports predate the current canary set: app 1's canaries were created 2026-12-08 11:17, the reports 2026-12-06. The suspect was URL-only (no source folder), so Tripwire could only read live responses and page text. "0 marks found" in a report from before the marks existed does not mean the clone is clean.
4. **Every channel acts on a complete notice, not on a similarity score.** DMCA requires six statutory elements and a designated agent; app stores require a listing, screenshots and a perjury representation; UDRP requires a trademark and bad-faith evidence; DSA requires an exact URL, an explanation and a good-faith statement. None of them accept "48% similar" as a claim.
5. **The highest-value build is a notice compiler plus evidence custodian, not a better score.** Lineup should answer: *who can act, what do they require, what do I have, what is missing, and what do I send?* The scoring can stay as a triage signal, but it must stop being the verdict.

---

## 1. What Lineup does today, grounded

### 1.1 The pipeline

`lineup.Run` refuses a same-origin comparison, walks a flow derived from the original app's top navigation, captures both sides with chromedp, scores pHash distance per step and accessibility-tree Jaccard, decodes Tripwire from the suspect folder and every JSON/HTML response, optionally asks a vision judge, computes a verdict, stores the report, and writes screenshots under the report id ([`lineup.go:186`](../../../internal/lineup/lineup.go), [`lineup.go:420`](../../../internal/lineup/lineup.go)).

The verdict is a weighted number, not a legal conclusion:

- without stage 2: `0.5 * pixelScore + 0.5 * a11yJaccard` ([`lineup.go:455-458`](../../../internal/lineup/lineup.go));
- with stage 2: `0.4 * pixelScore + 0.3 * a11yJaccard + 0.3 * mean(protectable claims)` ([`lineup.go:461-466`](../../../internal/lineup/lineup.go));
- `Copied` is true if there is at least one Tripwire hit, or if the run was conclusive and the blended similarity is at least `0.75` ([`lineup.go:473`](../../../internal/lineup/lineup.go));
- a step with no screenshot on one side gets distance `64` and is excluded from the pixel average; a capture failure makes the run `Inconclusive` ([`lineup.go:420-453`](../../../internal/lineup/lineup.go)).

This design is defensible as a triage tool. It is not defensible as the only number on the screen.

### 1.2 The user's 48% case, exactly

Read-only GETs on 2026-12-09:

```
GET /api/lineup/reports?appId=1
[{"id":3,"created":"2026-12-06T13:07:22Z","hits":0,"similarity":0.4824882075471698,
  "suspect":{"url":"http://127.0.0.1:8090"}},
 {"id":2,"created":"2026-12-06T13:06:45Z","hits":0,"similarity":0.478125,
  "suspect":{"url":"http://127.0.0.1:8090"}},
 {"id":1,"created":"2026-12-06T13:05:40Z","hits":0,"similarity":0.478125,
  "suspect":{"url":"http://127.0.0.1:8090"}}]
```

Report id 3's `report.json`:

```
app: Tradequote
suspect: http://127.0.0.1:8090
created: 2026-12-06T13:07:22Z
a11yJaccard: 0.20872641509433962
verdict.similarity: 0.4824882075471698
verdict.copied: false
verdict.inconclusive: false
verdict.summary: "No Tripwire mark was found and the two apps differ (48% similar)."
steps:
  Home          distance 2
  New quote     distance 2
  Materials     distance 4
  Quotes        distance 6
  Settings      distance 64  (no comparable capture)
```

A pHash distance of 2–6 out of 64 is visually near-identical; 64 means "nothing to compare". The stored 48% does not match the current stage-1 arithmetic (0.5 × 89% visual + 0.5 × 21% structure ≈ 55%), so treat it as a historical score; either way, the report is saying, in effect, *four of five screens look like the same app, but the DOM structure differs enough that the blend stays below "copied"*. That sentence is nowhere on the screen. Instead the user sees a gold 48% next to a badge that says "No copying found", and three nearly identical rows in the past-reports list ([`Lineup.tsx:820-845`](../../../cmd/sentinel-vantage/frontend/src/screens/Lineup.tsx), [`Lineup.tsx:906-946`](../../../cmd/sentinel-vantage/frontend/src/screens/Lineup.tsx)).

The live canary state explains the zero hits without excusing the display:

```
GET /api/tripwire/canaries?appId=1
first canary created 2026-12-08T11:17:16Z, origin "template", status "new"

GET /api/tripwire/canaries?appId=3
first canary created 2026-12-08T19:39:19Z, status "shipped"
```

The reports were made two days before those marks existed. A 0-hit report from 2026-12-06 cannot say anything about marks minted on 2026-12-08. `[INFERENCE]` Re-running the same suspect today would likely decode some of the current marks, but the old reports cannot be retroactively credited.

### 1.3 What the pack contains

`lineup.EvidencePack` builds:

- `report.json`
- `report.html` with screenshots embedded as data URIs
- `tripwire-hits.json`
- `tripwire-ledger.jsonl` when the matched sessions have ledger lines
- `witness-<id>.json` for the newest matching Witness bundle
- `notice-dmca.md`
- `notice-appstore-5.2.md`

([`pack.go:34-100`](../../../internal/lineup/pack.go).) The report id 3 zip I exported has six files (no ledger), 10,968 bytes:

```
report.json 1729
report.html 5154
tripwire-hits.json 441
witness-4.json 9105
notice-dmca.md 1897
notice-appstore-5.2.md 1502
```

Both notices start with `DRAFT — review and send it yourself; this is not legal advice` ([`pack.go:23-25`](../../../internal/lineup/pack.go)). The DMCA draft leaves the legal name, address, phone, email and signature blank, and includes the good-faith and perjury statements ([`pack.go:349-382`](../../../internal/lineup/pack.go)). The App Store draft cites Guideline 5.2 and separates function from protectable expression ([`pack.go:384-414`](../../../internal/lineup/pack.go)). That is a good start.

The problem is not the template. The problem is that the template is generated unconditionally, from a report whose own verdict says "no copying found". The `evidenceLines` function prints the verdict word; for this report it prints "no copying found" ([`pack.go:416-455`](../../../internal/lineup/pack.go)). A host reading that notice would reasonably ask why the sender is asking for a takedown of something their own evidence says is not copied.

### 1.4 The signed evidence pack (the other pack)

There are two pack implementations in the repo. `internal/lineup/pack.go` is the Lineup zip above. `internal/evidence/pack.go` is the standalone evidence artifact: it joins Tripwire marks, Perimeter's ledger, and Witness into one zip; it carries a manifest with SHA-256 per item, an Ed25519 signature, and a verifier that checks file hashes, the signed manifest, and the recorded chain verdict ([`internal/evidence/pack.go:1-15`](../../../internal/evidence/pack.go), [`pack.go:161`](../../../internal/evidence/pack.go), [`verify.go:39`](../../../internal/evidence/verify.go)). Its own package comment is the right disclaimer: it proves a client at an address received certain bytes at a time; it does not prove a named human did it, and turning an address into a person is "a subpoena or a platform takedown" ([`internal/evidence/pack.go:1-15`](../../../internal/evidence/pack.go)).

Lineup's zip does not use that machinery ([`pack.go:1-20`](../../../internal/lineup/pack.go)). That is the single biggest evidence-integrity gap: the Lineup pack is a useful human report, but it is not a signed, timestamped, tamper-evident artifact.

### 1.5 What a user can actually do on the screen

The Lineup screen lets the user pick an original app, a suspect URL or folder, optionally consent to the cloud judge, run the comparison, open past reports, view screenshots, view Tripwire hits and sessions, view stage-2 claims, and export the pack ([`Lineup.tsx:272-780`](../../../cmd/sentinel-vantage/frontend/src/screens/Lineup.tsx), export at [`Lineup.tsx:460-473`](../../../cmd/sentinel-vantage/frontend/src/screens/Lineup.tsx)).

It does not let the user:

- pick a channel (host, app store, registrar, marketplace);
- see what that channel requires;
- see which required fields are missing;
- get a host or designated-agent lookup;
- capture a third-party archive;
- redact personal data;
- track what was sent and when;
- see a "what this proves / does not prove" paragraph;
- see a next-best action when the verdict is "not copied".

That is why it reads as a demo: the screen ends at a number, and the number is not an action. The past-reports list also shows one row per run and does not group by suspect, so repeating the same comparison produces the three near-identical rows the user saw ([`Lineup.tsx:820-845`](../../../cmd/sentinel-vantage/frontend/src/screens/Lineup.tsx)).

---

## 2. How copy cases are actually acted on

### 2.1 DMCA §512(c)(3): the workhorse for hosted copies

A US host that stores user material gets a safe harbor only if it has a designated agent and responds expeditiously to a compliant notice ([17 U.S.C. §512(c)](https://www.law.cornell.edu/uscode/text/17/512)). The notice must be a written communication to the designated agent and include substantially:

1. a physical or electronic signature of a person authorized to act for the owner;
2. identification of the copyrighted work, or a representative list if multiple works are on one site;
3. identification of the infringing material and information reasonably sufficient to locate it;
4. information reasonably sufficient to contact the complainant;
5. a statement of good-faith belief that the use is not authorized by the owner, its agent, or the law;
6. a statement that the information is accurate and, under penalty of perjury, that the complainant is authorized to act for the owner.

([17 U.S.C. §512(c)(3)(A)](https://www.law.cornell.edu/uscode/text/17/512); the Copyright Office restates the same six elements at [DMCA Designated Agent Directory](https://www.copyright.gov/dmca-directory/).)

Practical consequences:

- **Send it to the designated agent, not the general contact.** The Copyright Office maintains the public directory ([copyright.gov/dmca-directory](https://www.copyright.gov/dmca-directory/)). A notice to a general `support@` address is not reliably a §512(c)(3) notice; use the designated agent.
- **A host is not a court.** It will not weigh your 48% score. It checks whether the notice is complete and whether the material is at the URL you named. If the notice is incomplete, it may ignore it or ask you to fix it; the statute says an incomplete notice does not give the provider actual knowledge ([§512(c)(3)(B)](https://www.law.cornell.edu/uscode/text/17/512)).
- **A bad-faith notice has its own liability.** §512(f) makes a person who knowingly materially misrepresents that material is infringing liable for damages, costs and attorneys' fees ([§512(f)](https://www.law.cornell.edu/uscode/text/17/512)). This is why a draft that says "no copying found" must never be sent as a DMCA notice.
- **The user can be countersued by counter-notice.** The host must notify the subscriber, and after a compliant counter-notice it must restore the material in 10–14 business days unless the complainant files a court action ([§512(g)(2)](https://www.law.cornell.edu/uscode/text/17/512)). A notice is the start of a process, not the end.
- **A subpoena is available to identify the subscriber** if the notice meets §512(c)(3)(A) ([§512(h)](https://www.law.cornell.edu/uscode/text/17/512)). That is a lawyer step, not a Lineup button.
- **Registration is not required for the notice itself, but it matters for statutory damages and timely registration.** `[INFERENCE]` from the structure of the Act; see [17 U.S.C. §412](https://www.law.cornell.edu/uscode/text/17/412). Do not tell users a registration is required to send a notice.

What this means for Lineup: the DMCA draft is the closest fit to what Lineup already produces. It needs a host/agent target, an exact URL list, a work identification, a "this is expression, not function" paragraph, and a preflight that refuses to generate it when the verdict is not copied and there is no mark.

### 2.2 Hosting and CDN abuse: who can actually remove the copy

The most common mistake is sending a takedown to the CDN. Cloudflare says plainly that for its pass-through security and CDN services it "does not host content" and "cannot remove content from the Internet that we do not host"; it forwards the report to the website operator and hosting provider, and only removes content for services that actually store it (Pages, Workers, Stream, Images, KV) ([Cloudflare abuse approach](https://www.cloudflare.com/trust-hub/abuse-approach/)). A Lineup notice that treats Cloudflare as the host will be forwarded at best and ignored at worst.

The host-specific requirements:

| Provider | Where to send | What they require / do | Notes for Lineup |
|---|---|---|---|
| **Vercel** | Abuse form at [vercel.com/abuse](https://vercel.com/abuse); DMCA agent `dmca@vercel.com`, Vercel Inc., Attn: DMCA, 440 N Barranca Ave #4133, Covina, CA 91723 | Statutory §512(c)(3) elements; policy says the owner "must first have attempted to resolve the issue with the owner and/or administrator"; Vercel can disable a whole deployment or specific pages, and warns a new deployment can reappear ([Vercel DMCA policy](https://vercel.com/legal/dmca-policy)) | A cover letter that says "I contacted the site owner on [date] and received no response" is part of the Vercel preflight. |
| **Netlify** | `copyright@netlify.com`; form at [netlify.com/dmca-submit](https://www.netlify.com/dmca-submit/) | The six statutory elements plus the statement "I have read and understand Netlify's Guide to Filing a DMCA Notice"; may publish the notice at `github.com/netlify/dmca` and share it with Lumen; free-tier accounts may be disabled on a notice ([Netlify DMCA policy](https://www.netlify.com/dmca/), [submit guide](https://www.netlify.com/dmca-submit/)) | Warn the user that the notice may become public. Redact personal data before sending. |
| **Cloudflare** | [abuse.cloudflare.com](https://abuse.cloudflare.com/) | For CDN/pass-through: forwards to site operator and host, supplies the origin IP to the host; for hosted products: may remove; follows DMCA notice-and-takedown for copyright/trademark ([Cloudflare abuse approach](https://www.cloudflare.com/trust-hub/abuse-approach/)) | Lineup must detect "CDN in front, host elsewhere" and generate a forwarding cover letter, not a direct takedown. |
| **AWS** | Abuse form at [support.aws.com/#/contacts/report-abuse](https://support.aws.com/#/contacts/report-abuse); `trustandsafety@support.aws.com` | For content abuse: URL and description; for DMCA: a valid DMCA complaint; AWS "won't open attachments under any circumstance" and wants plaintext in the body ([AWS abuse reporting](https://repost.aws/knowledge-center/report-aws-abuse), [AWS DMCA](https://repost.aws/knowledge-center/submit-dmca-notice)) | The notice must be copy-pasteable plaintext, not only a PDF attachment. |
| **GitHub** | Copyright claims form at [github.com/contact/dmca](https://github.com/contact/dmca) | Repo/package URL; specific files; forks are not automatically disabled; ~1 business day to remove or let the user edit; notices published at [github.com/github/dmca](https://github.com/github/dmca) ([GitHub DMCA policy](https://docs.github.com/en/site-policy/content-removal-policies/dmca-takedown-policy)) | A source-folder clone needs a repo URL, commit SHA, and the exact files, not a generic "my app". |
| **npm** | GitHub copyright form, select "npm"; `copyright@github.com` | npm follows GitHub's DMCA policy; GitHub's form is the fastest route ([npm DMCA policy](https://docs.npmjs.com/policies/dmca)) | Package name/version is the identifier; a repo URL alone is not enough. |

Two practical rules follow:

- **Host vs CDN vs registrar is a lookup, not an assumption.** WHOIS/RDAP, DNS, ASN, `Server`/`Via` headers and the page's own "Powered by" footer all help. `[INFERENCE]` A small host-detection function is enough for the common cases; a full IP-intelligence service is not needed for the hackathon.
- **Non-copyright abuse is a different channel.** If the copy is not copyrightable (pure idea, functional UI, public data), a host's copyright process is the wrong tool. Use the host's acceptable-use/abuse form and cite the ToS clause; expect the host to be more discretionary.

### 2.3 Domain registrars and UDRP: trademark only

The UDRP is not a copyright remedy. ICANN states that "most types of trademark-based domain-name disputes" go to agreement, court, or arbitration, and abusive registrations can go to an approved dispute-resolution provider ([ICANN UDRP](https://www.icann.org/en/contracted-parties/consensus-policies/uniform-domain-name-dispute-resolution-policy/uniform-domain-name-dispute-resolution-policy-01-01-2020-en)). A registrar acts on the domain, not the content: WHOIS accuracy, hijacking, and technical abuse are its lane; content complaints are usually pointed at the host or the UDRP. Cloudflare's registrar page says concerns about content are generally not properly addressed by registrars, which can only act on entire domains ([Cloudflare abuse approach, registrar services](https://www.cloudflare.com/trust-hub/abuse-approach/)). WIPO's guide states the three elements:

1. the domain is identical or confusingly similar to a trademark or service mark in which the complainant has rights;
2. the registrant has no rights or legitimate interests in the domain;
3. the domain was registered and is being used in bad faith.

([WIPO UDRP Guide](https://www.wipo.int/amc/en/domains/guide/).) Bad-faith examples include registering to sell to the mark owner, blocking the mark owner, disrupting a competitor, or attracting users for commercial gain by confusion ([WIPO Guide, §A](https://www.wipo.int/amc/en/domains/guide/)).

Cost and time: WIPO says a single-panel case for 1–5 domains is **USD 1,500**, and a case normally completes within **2 months** if there are no procedural issues ([WIPO Guide, §B](https://www.wipo.int/amc/en/domains/guide/)). The respondent gets 20 days to respond, with a possible 4-day extension ([WIPO Guide, §D](https://www.wipo.int/amc/en/domains/guide/)).

For Lineup: UDRP should be a **checklist with an exhibit list**, not a draft complaint. It should appear only when the user has a trademark (registered or adequately pleaded unregistered) and the suspect uses a confusing domain. A copied UI is evidence of bad faith or of the copy, but it is not the basis of the UDRP claim. Sending a UDRP for copyright alone wastes $1,500 and can invite a reverse-domain-name-hijacking finding.

### 2.4 App stores: discretionary, reviewer-facing, perjury-backed

**Apple.** Guideline 5.2 is the intellectual-property rule: don't use protected third-party material without permission; don't include "misleading, false, or copycat representations, names, or metadata"; apps should be submitted by the person or entity that owns or licenses the IP ([App Review Guidelines 5.2](https://developer.apple.com/app-store/review/guidelines/)). Apple's dispute forms say you provide contact details, identify and describe the alleged infringement, and give a representation **under penalty of perjury** that you are or represent the rights holder ([Apple Dispute Forms](https://www.apple.com/legal/intellectual-property/dispute-forms/)). The App Store form is the right route; Apple Legal is not a court and reviews the claim.

**Google Play.** The IP policy prohibits apps and developer accounts that infringe copyright, trademark, patent or trade secret, and says Google will respond to "clear notices of alleged copyright infringement" through its copyright procedures; trademark complaints have their own form ([Google Play IP policy](https://support.google.com/googleplay/android-developer/answer/9888072)). The copyright route is Google's legal troubleshooter ([Google copyright procedures](https://support.google.com/legal/troubleshooter/1114905)).

**Chrome Web Store.** The program policies prohibit IP infringement and say Google will respond to clear notices of alleged copyright infringement; the policy links the DMCA tool ([Chrome Web Store IP policy](https://developer.chrome.com/docs/webstore/program-policies/impersonation-and-intellectual-property)). The Chrome Web Store also has an impersonation policy, which is often a better fit than copyright for a lookalike extension that uses the same name/icon.

What this means for Lineup: app-store notices need **listing metadata** (app name, developer, App Store/Play/Chrome ID, listing URL), **screenshots of the listing and the app**, and a short **"protectable expression, not function"** section. They do not need a 20-page report. Apple's perjury line and Google's "clear notice" line mean the same discipline as DMCA: don't overclaim.

### 2.5 Product Hunt and marketplaces

Product Hunt's help center gives the concrete marketplace pattern: email `hello@producthunt.com` with (1) contact information, (2) a description of the copyrighted work, (3) a link to the allegedly infringing content, (4) a good-faith statement, and (5) an electronic or physical signature; it points to its Copyright Dispute Policy and the DMCA ([Product Hunt copyright help](https://help.producthunt.com/en/articles/2792021-what-if-i-see-something-on-product-hunt-that-infringes-my-copyright), [Copyright Dispute Policy](https://www.producthunt.com/copyright-dispute)).

Other marketplaces (theme/template/plugin stores, Gumroad-style storefronts, code marketplaces) generally follow the same DMCA pattern: a designated agent or a copyright form, the six elements, and publication/transparency. `[INFERENCE]` The exact contact differs; Lineup should use a **generic marketplace template** with platform-specific fields rather than pretend one form fits all.

### 2.6 EU Digital Services Act: notice-and-action for intermediaries

The DSA applies to **intermediary services** (mere conduit, caching, hosting), not to the copier's own website. A hosting provider must provide an easy, electronic notice mechanism, and a notice should contain:

1. a sufficiently substantiated explanation of why the information is illegal;
2. a clear indication of the exact electronic location (the exact URL or URLs), plus any additional information needed to identify the content;
3. the name and email address of the notifier;
4. a statement confirming the notifier's bona fide belief that the information and allegations are accurate and complete.

([DSA Art. 16(1)–(2)](https://eur-lex.europa.eu/eli/reg/2022/2065/oj/eng).) A notice gives the host actual knowledge only if it lets a diligent provider identify the illegality "without a detailed legal examination" ([Art. 16(3)](https://eur-lex.europa.eu/eli/reg/2022/2065/oj/eng)). The host must confirm receipt, notify the notifier of its decision and redress options, and process the notice in a timely, diligent, non-arbitrary and objective manner ([Art. 16(4)–(6)](https://eur-lex.europa.eu/eli/reg/2022/2065/oj/eng)). If it restricts the content, it must give the affected user a **statement of reasons** ([Art. 17](https://eur-lex.europa.eu/eli/reg/2022/2065/oj/eng)).

Hosting liability itself is conditional: the provider is not liable if it lacks actual knowledge and, on obtaining it, acts expeditiously to remove or disable access ([DSA Art. 6](https://eur-lex.europa.eu/eli/reg/2022/2065/oj/eng)). Recital 11 makes clear the DSA is without prejudice to EU copyright law, including the InfoSoc and DSM directives ([DSA recital 11](https://eur-lex.europa.eu/eli/reg/2022/2065/oj/eng)).

For Lineup: the DSA template is a **short, exact-URL, facts-only notice** with the four Art. 16 elements and a request for the Art. 17 statement of reasons. It should not be used for a US host, a non-EU host, or the copier's own site. It should be available in the language of the host's member state where possible. `[INFERENCE]` For a solo developer, a single English template plus a note "translate before sending" is enough.

### 2.7 Direct letter, preservation, and court

A direct cease-and-desist letter is often the fastest route when the copier is identifiable: it can demand removal, preservation of evidence, an accounting, and a response deadline. It is also the easiest to get wrong: accusations of copying can be defamatory if published, and a demand that is not backed by a legal theory can be ignored or used against the sender. `[INFERENCE]` Lineup should generate a **draft letter with a lawyer-review banner**, not a send button.

A preservation letter is the right first step when the copy is still live and the host process will take days: ask the host and the copier to preserve logs, deployments, repository history, and account data. It is not a takedown; it is evidence hygiene.

Court is a different product. The evidence pack's job there is chain of custody, hashes, timestamps, and reproducibility, not a pretty HTML report.

### 2.8 Channel summary

| Channel | Who acts | Legal basis | What they will do | What they will not do | Lineup fit |
|---|---|---|---|---|---|
| DMCA to host | Host's designated agent | 17 U.S.C. §512(c)(3) | Remove/disable the named material, notify subscriber | Judge ownership, decide fair use, award damages | **Strong** — Lineup has the comparison, marks and witness |
| Host abuse form | Host trust & safety | ToS / AUP; DMCA if copyright | Investigate, warn, suspend, remove | Act on a non-copyright claim without a ToS hook | **Strong** for hosted copies; needs host lookup |
| CDN abuse | CDN abuse team | Usually forwards | Forward to host/operator; remove only hosted products | Remove origin content it does not host | **Medium** — needs "CDN, not host" detection |
| GitHub/npm | GitHub copyright | §512(c)(3) | Disable repo/package or let user edit | Disable forks automatically | **Strong** for source-folder clones |
| Registrar/UDRP | WIPO/other provider | Trademark (UDRP) | Transfer/cancel domain | Decide copyright; award damages | **Weak** — checklist/exhibit only |
| Apple App Store | App Review / Apple Legal | Guideline 5.2 + DMCA | Reject/remove app, terminate account | Award damages; adjudicate ownership | **Medium** — needs listing metadata |
| Google Play | Play trust & safety | IP policy + DMCA | Remove app/account | Adjudicate ownership | **Medium** |
| Chrome Web Store | Google | IP/impersonation policy + DMCA | Remove extension | Adjudicate ownership | **Medium** |
| Product Hunt/marketplace | Platform trust & safety | DMCA/ToS | Remove listing | Adjudicate ownership | **Medium** — generic template |
| EU DSA | Hosting intermediary | DSA Art. 16/17 | Remove/disable, statement of reasons | Apply to non-intermediaries; general monitoring | **Medium** — exact URL + Art. 16 fields |
| Court | Judge | Copyright/trade dress/etc. | Injunction, damages, costs | Act on a similarity score alone | **Long-term** — signed evidence pack |

Cost and time, in one place: a DMCA notice has no government filing fee (the cost is your time and any lawyer review), and the host's counter-notice window is 10–14 business days; GitHub gives the user about 1 business day to edit before disabling; a UDRP case is USD 1,500 for 1–5 domains and normally takes about 2 months; litigation is the expensive path and is measured in months or years. `[INFERENCE]` for the "no filing fee" and litigation-timeline points; the GitHub and UDRP numbers are cited above.

---

## 3. What right are you actually claiming?

This is the part Lineup's UI currently compresses into one "similarity" number. The legal theories are not interchangeable, and each has a different evidence requirement.

### 3.1 Copyright: expression, not idea

Copyright protects original expression fixed in a tangible medium; it does not protect "any idea, procedure, process, system, method of operation, concept, principle, or discovery" ([17 U.S.C. §102](https://www.law.cornell.edu/uscode/text/17/102)). The Supreme Court applied that limit to software in *Google LLC v. Oracle America*: even assuming the copied Java API declaring code was copyrightable, Google's copying of ~11,500 lines (0.4% of the API) to let programmers use a familiar interface in a new mobile platform was fair use ([Google v. Oracle, 593 U.S. ___ (2021)](https://www.supremecourt.gov/opinions/20pdf/18-956_d18f.pdf)). The Court emphasized that computer programs are functional and that fair use must distinguish expressive from functional features.

For a copied app, the copyright claim is strongest when you can point to:

- literal code (source or minified) copied, not just reimplemented;
- original text, images, illustrations, copy, data selection/arrangement, or audio;
- a distinctive visual composition, not a standard layout or functional UI;
- evidence that the copier had access to your work and produced a substantially similar expression.

It is weakest when the copy is a reimplementation of the same idea, a standard pattern, a generic dashboard, or a functional API. *Feist* is the other limit: facts are not original, and a compilation is protected only in its original selection, coordination or arrangement ([Feist v. Rural Telephone, 499 U.S. 340 (1991)](https://www.oyez.org/cases/1990/89-1909)). A clone that copies 2,000 material rows may be copying facts, not expression, unless the selection/arrangement or the data itself is original.

EU software law says the same thing more explicitly: protection applies to the expression of a program, and "ideas and principles which underlie any element of a computer program, including those which underlie its interfaces, are not protected" ([Directive 2009/24/EC, Art. 1(2)](https://eur-lex.europa.eu/eli/dir/2009/24/oj/eng)). That does not mean a clone is free; it means the claim must identify expression, not just behavior.

### 3.2 Trade dress: the look, if it identifies the source

Trade dress is a trademark-like claim to the appearance of a product or its packaging. For unregistered product design, the Supreme Court held that a plaintiff must show **secondary meaning**: the design must be distinctive of the source, not just attractive or functional ([Wal-Mart Stores v. Samara Brothers, 529 U.S. 205 (2000)](https://www.oyez.org/cases/1999/99-150)). The statute also puts the burden on the trade-dress plaintiff to prove the matter is **not functional** ([15 U.S.C. §1125(a)(3)](https://www.law.cornell.edu/uscode/text/15/1125)).

For software UI, trade dress is a hard claim: most layouts, colors, and controls are functional or generic; secondary meaning requires market recognition; and the claimed dress must be defined precisely. It is more plausible for a distinctive visual identity (a character, an illustrated world, a signature storefront) than for "a sidebar, a table, and a gold button". A design patent is a separate, stronger route for an ornamental design, but it requires a patent.

Lineup's stage-2 "protectability" field already distinguishes expression / mixed / function ([`lineup.go:63-71`](../../../internal/lineup/lineup.go)). Trade dress should be a separate flag: "claimed as source identifier / secondary meaning evidence" — not just "looks similar".

### 3.3 EU/UK database right: narrow, and not a US right

The EU Database Directive creates two layers: copyright for original databases (selection/arrangement) and a **sui generis** right for databases with a substantial investment in **obtaining, verifying or presenting** the contents ([Directive 96/9/EC, Art. 7](https://eur-lex.europa.eu/eli/dir/1996/9/oj/eng); EPRS summary at [Revision of Directive 96/9/EC](https://www.europarl.europa.eu/RegData/etudes/BRIE/2021/694232/EPRS_BRI(2021)694232_EN.pdf)). The right prevents extraction and/or re-utilisation of the whole or a substantial part, qualitatively or quantitatively, and lasts 15 years (running from 1 January of the year after completion), renewable on substantial new investment ([EPRS summary](https://www.europarl.europa.eu/RegData/etudes/BRIE/2021/694232/EPRS_BRI(2021)694232_EN.pdf)).

The Court of Justice narrowed it sharply:

- In the *Fixtures Marketing* / *BHB v. William Hill* line, investment in **creating** the data does not count; the database must be a product of investment in **obtaining** existing independent materials, not a spin-off of the main activity ([CJEU C-203/02, BHB v. William Hill](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:62002CJ0203); EPRS summary).
- *Football Dataco v. Yahoo* confirmed that the copyright layer requires originality in selection/arrangement, and the sui generis layer requires substantial investment in obtaining/verifying/presenting, not in creating the data ([CJEU C-604/10](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:62010CJ0604); EPRS summary).
- *Ryanair v. PR Aviation* held that a database outside both copyright and sui generis protection can still be subject to contractual restrictions on use ([EPRS summary](https://www.europarl.europa.eu/RegData/etudes/BRIE/2021/694232/EPRS_BRI(2021)694232_EN.pdf)).

The US has no equivalent sui generis database right; *Feist* leaves factual compilations thin. A US claim for copied data is more likely contract, trade secret (if not public), unfair competition, or copyright in the original selection/arrangement.

For Lineup: a Tripwire row in a catalog is excellent evidence of **copying**, but it is not by itself a database-right claim. The notice should say what the data is, where it came from, how it was selected/arranged, and why the taking is substantial — or plead contract/ToS instead.

### 3.4 Trademark, patent/design, trade secret, contract, unfair competition

| Theory | What it protects | What Lineup can show | Main limit |
|---|---|---|---|
| Trademark | Names, logos, source identifiers; confusion | Same/similar name, logo, listing metadata | Needs use as a mark and likelihood of confusion; not the code |
| Design patent | Ornamental design of a product | Screenshots, visual comparison | Needs a granted patent; infringement is a visual test |
| Trade secret | Non-public information with reasonable secrecy | Source folder, internal logic, data | Public web output is not secret; need access/misappropriation |
| Contract/ToS | Whatever the terms say (subject to law) | Scraping logs, account terms, robots | Enforceability varies; *Meta v. Bright Data* shows limits for public data |
| Unfair competition / passing off | Confusion, misrepresentation | Lookalike branding, copycat listing | Jurisdiction-specific; often overlaps trademark |
| Copyright | Original expression | Code, text, images, selection/arrangement | Idea/function, fair use, thin facts |

The *Meta v. Bright Data* line is a useful caution: a federal court rejected Meta's breach-of-contract claim over scraping **public** data, and Meta later dropped the case ([order](https://www.govinfo.gov/content/pkg/USCOURTS-cand-3_23-cv-00077/pdf/USCOURTS-cand-3_23-cv-00077-7.pdf), [TechCrunch](https://techcrunch.com/2024/02/26/meta-drops-lawsuit-against-web-scraping-firm-bright-data-that-sold-millions-of-instagram-records)). Public copying is not automatically a contract breach; CFAA liability is a separate question. That does not make it lawful in every case; it means the notice must name the right theory, not just "they scraped us".

### 3.5 Cases worth knowing

| Case | Holding | Why it matters for Lineup |
|---|---|---|
| *Google v. Oracle* (2021) | Copying 11,500 lines of Java API declaring code was fair use; functional interfaces are different | A clone can copy a lot and still be fair use; the claim must focus on expression |
| *Feist v. Rural* (1991) | Facts are not original; compilation needs original selection/arrangement | Copied data rows are not automatically copyright infringement |
| *Tetris Holding v. Xio* (D.N.J. 2012) | A clone that copied the look and feel of Tetris infringed; game rules can be expressed in a protectable way | Visual/style copying can be actionable when it goes beyond the idea |
| *Spry Fox v. 6Waves* (W.D. Wash. 2012) | Triple Town vs. Yeti Town plausibly substantially similar; motion to dismiss denied | A close clone of a game's expression can survive early dismissal |
| *Wal-Mart v. Samara* (2000) | Product-design trade dress needs secondary meaning | A functional UI is hard to protect as trade dress |
| *BHB v. William Hill* (CJEU 2004) | Database right requires investment in obtaining, not creating, data; spin-off databases excluded | A catalog you created may not have sui generis protection |
| *Ryanair v. PR Aviation* (CJEU 2015) | Contract can restrict use of an unprotected database | ToS/contract may be the practical claim for scraped data |
| *Meta v. Bright Data* (N.D. Cal. 2024) | Public-data scraping did not breach the contract claim; Meta dropped the case | Public copying is not automatically a legal wrong |

The pattern: **courts protect expression and source-identifying appearance, not effort, function, or facts.** Lineup's job is to surface the expression and the provenance, not to assert that similarity equals infringement.

---

## 4. What makes evidence credible

### 4.1 Five properties

A host, an app store, or a court will implicitly ask five questions:

1. **Authenticity** — is this really what the suspect site showed, or a mock-up?
2. **Integrity** — has anything been altered since capture?
3. **Time** — when was it captured, and can that time be trusted?
4. **Custody** — who captured it, with what tool, and where has it been since?
5. **Reproducibility** — can someone else verify it without trusting you?

Lineup's Witness bundle and Ed25519 pack answer some of these; the Lineup zip answers almost none of them. `[INFERENCE]`

### 4.2 Artifact-by-artifact

| Artifact | What it proves | What it does not prove | How to make it credible |
|---|---|---|---|
| Screenshot | What a browser rendered at a moment | That the page was served to anyone else; that the DOM matches | Include URL bar, full page, viewport, browser/version, UTC time, tool version; hash the PNG; keep the raw file |
| Raw HTML/DOM | The served structure | Visual appearance; user-specific state | Store the exact bytes, response headers, status, and a SHA-256; capture with a clean browser profile |
| HAR/network log | Requests, responses, headers, timing | That the server is the origin (CDN/proxy) | Include request/response bodies where lawful; record DNS/ASN/TLS cert |
| pHash/visual distance | Perceptual similarity of two images | Copying; authorship; legal similarity | Publish the algorithm, hash size, distance scale, and the images; do not present it as a percentage of infringement |
| Accessibility tree / DOM Jaccard | Structural similarity | Visual similarity; legal similarity | Store the tree, the shingle method, and the score; explain the scale |
| Tripwire mark | A value unique to the original appeared in the suspect | Who put it there; that the suspect copied the whole app | Include the mark, the session, the ledger line, the first-seen time, and the Witness digest that predates the copy |
| Perimeter ledger | A client at an address received specific bytes at a time | A named human; intent | Keep the chained ledger, the `served` identity, `body_sha`, IP hash, UA, timestamp; sign the excerpt |
| Witness bundle | The original existed as of a time | That the suspect copied it | Include the digest, timestamp, TSA/Rekor evidence, and a verification path |
| AI judge claim | A model's opinion about a feature | A legal conclusion; a fact | Keep the model, prompt, two runs, cited nodes/regions, and human review; never let it be the only evidence |
| Notice + transmission record | What you sent, to whom, when | That the recipient acted | Keep the sent copy, the channel, the timestamp, the tracking number, and the response |

### 4.3 Hashes, timestamps, and signatures

- **Hashes.** FRE 902(14) lets a qualified person authenticate data copied from an electronic device, storage medium, or file by a process of digital identification; the committee note explicitly describes comparing hash values ([FRE 902(14)](https://www.law.cornell.edu/rules/fre/rule_902)). A SHA-256 per artifact, plus a manifest digest, is the minimum.
- **Timestamps.** RFC 3161 defines a Time-Stamp Authority that signs a hash and asserts the datum existed at a time; the TSA must not examine the imprint, only its length ([RFC 3161](https://www.rfc-editor.org/rfc/rfc3161)). In the EU, a **qualified** electronic time stamp enjoys a presumption of the accuracy of the date/time and the integrity of the data ([eIDAS Art. 41(2)](https://eur-lex.europa.eu/eli/reg/2014/910/oj/eng)).
- **Signatures.** The standalone evidence pack signs its manifest with Ed25519 and carries the public key, so a reader can verify it without Sentinel ([`internal/evidence/pack.go`](../../../internal/evidence/pack.go), [`verify.go:39`](../../../internal/evidence/verify.go)). Lineup's zip should do the same.
- **Business records.** A log kept in the ordinary course can be authenticated by a custodian's certification under FRE 902(11); the Perimeter ledger is a natural business record. `[INFERENCE]`
- **Notarization.** A notary acknowledgment can authenticate a document under FRE 902(8); for a screenshot, a notary can attest identity/time, but the hash and the raw file still matter more. `[INFERENCE]`

### 4.4 Third-party captures

- **Internet Archive Save Page Now** gives a third-party, timestamped capture. The Wayback availability API returns the closest snapshot and its timestamp ([Wayback API](https://archive.org/help/wayback_api.php)). It is not guaranteed to capture JavaScript-heavy pages, but it is independent evidence.
- **archive.today** creates a text and graphical snapshot and a short link to an "unalterable record" ([archive.today](https://archive.ph/)). It is manual and has no supported public API; use it as a second capture, not the only one.
- **Your own capture** is still necessary because archive services may not render the app, log in, or capture the API responses. The third-party capture corroborates; it does not replace the raw artifacts.

### 4.5 Chain of custody

NIST SP 800-86 describes the forensic process: identify, preserve, acquire, examine, analyze, report; it emphasizes documentation, integrity, and continuity ([NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final)). For Lineup, a chain-of-custody log should record:

- who ran the capture (user/machine);
- when it started and finished (UTC);
- the tool and version, browser and version, viewport, user agent;
- the URLs, HTTP status, response headers, and IP/ASN;
- the SHA-256 of every artifact before and after storage;
- where the artifacts were stored and who had access;
- any redaction and the hash of both the original and the redacted copy.

A simple `capture-manifest.json` plus a `custody.log` is enough for a host or a lawyer; a court may want a declaration.

### 4.6 What weakens evidence

- A screenshot with no URL, timestamp, or browser context.
- An image that has been cropped, annotated, or re-encoded without keeping the original.
- A similarity percentage with no images, algorithm, or scale.
- A self-hosted capture with no hash and no third-party corroboration.
- A live page that has changed since the capture, with no archived copy.
- An AI summary with no cited nodes or screenshots.
- A claim that "the AI said it copied" without the model, prompt, runs, and human review.
- A notice that asserts ownership or good faith the sender cannot honestly state.
- A pack that includes the copier's personal data when the channel does not need it.

### 4.7 What Lineup has, and what it must add

Has:

- screenshots per step, stored under the report id ([`lineup.go:599-645`](../../../internal/lineup/lineup.go));
- pHash distance and a11y Jaccard, with the algorithm in code;
- Tripwire hits, sessions, candidates, ledger excerpt;
- Witness reference with digest, created time, TSA/Rekor flags;
- an Ed25519-signed standalone pack in `internal/evidence`.

Must add for Lineup's own zip:

- a `capture-manifest.json` with SHA-256 per artifact and a manifest digest;
- an RFC 3161 timestamp over the manifest digest (free TSA endpoints exist; `[INFERENCE]` a public TSA is enough for a first version);
- raw HTML/HAR/JSON artifacts, not only screenshots;
- a third-party archive capture (Save Page Now) with the archive URL and time;
- a `custody.log` and a `verify` script;
- a `what-this-proves.md` that states the limits in plain language.

---

## 5. What Lineup must produce, per channel

### 5.1 The common evidence pack

Every channel gets the same core pack, with a channel-specific notice on top.

```
lineup-evidence-<id>/
  README.md                     # what this is, how to verify, what it does not prove
  report.json                   # machine-readable report
  report.html                   # human-readable report, screenshots embedded
  capture-manifest.json         # tool/version/time/URLs/hashes
  custody.log                   # who/when/where/how
  artifacts/
    page-01.html
    page-01.har
    page-01.png
    page-01.dom.json
    page-01.a11y.json
    api-01.json
  tripwire-hits.json
  tripwire-ledger.jsonl
  witness-<id>.json
  timestamp.tsr                 # RFC 3161 over the manifest digest
  timestamp.pem                 # TSA certificate chain
  signature.json                # Ed25519 over the manifest digest
  verify                        # script + instructions
  notices/
    dmca-<host>.md
    host-abuse-<host>.md
    github.md
    npm.md
    appstore-5.2.md
    googleplay.md
    chromewebstore.md
    udrp-checklist.md
    dsa-art16.md
    marketplace.md
    cease-and-desist.md
  notice-log.json               # sent/response/deadline/outcome
```

The `capture-manifest.json` should carry at least:

```json
{
  "v": 1,
  "created": "2026-12-09T19:00:00Z",
  "tool": {"name": "sentinel-lineup", "version": "..."},
  "browser": {"name": "chromium", "version": "...", "viewport": "1440x900"},
  "original": {"url": "...", "origin": "...", "ip": "...", "asn": "...", "tls_sha256": "..."},
  "suspect": {"url": "...", "origin": "...", "ip": "...", "asn": "...", "tls_sha256": "..."},
  "steps": [
    {"name": "Home", "url": "...", "status": 200, "html_sha256": "...",
     "screenshot_sha256": "...", "dom_sha256": "...", "a11y_sha256": "...",
     "phash": "...", "captured_at": "..."}
  ],
  "artifacts": [{"name": "artifacts/page-01.png", "sha256": "...", "bytes": 12345}],
  "archive": {"service": "wayback", "url": "...", "captured_at": "..."},
  "manifest_sha256": "..."
}
```

This is deliberately boring. Boring is what a host or a court can verify.

### 5.2 The notice schema

Every notice should be generated from the same `Notice` object, with channel-specific required fields:

```json
{
  "channel": "dmca|host_abuse|github|npm|apple|googleplay|chrome|udrp|dsa|marketplace|letter",
  "recipient": {"name": "...", "role": "designated_agent|abuse|review|registrar", "email": "...", "form_url": "..."},
  "sender": {"legal_name": "", "address": "", "phone": "", "email": "", "signature": ""},
  "work": {"title": "", "type": "software|website|content|database", "original_url": "",
           "first_publication": "", "registration": "", "witness_digest": ""},
  "suspect": {"urls": [], "host": "", "app_id": "", "package": "", "domain": ""},
  "claim": {"theory": "copyright|trade_dress|database|trademark|contract|trade_secret",
            "protected_expression": [], "functional_exclusions": []},
  "evidence": {"tripwire_hits": [], "sessions": [], "similarity": 0,
               "visual_similarity": 0, "structure_similarity": 0,
               "artifacts": [], "archive_url": ""},
  "statements": {"good_faith": false, "accuracy_perjury": false, "bona_fide_dsa": false},
  "attachments": [],
  "preflight": {"passed": false, "missing": [], "warnings": []}
}
```

The point is not the JSON; it is that the UI can show **what is missing** before the user downloads a draft.

### 5.3 Channel matrix: required fields, evidence, and what is missing today

| Channel | Required fields | Evidence to attach | Lineup today | Must add |
|---|---|---|---|---|
| **DMCA** | Signature; work ID (name/type/original URL/first publication/registration optional); exact suspect URL(s); contact; good-faith; accuracy/perjury | report, screenshots, Tripwire hits/ledger, Witness, manifest, archive | Generic `notice-dmca.md` with blanks; no host, no URL list, no preflight; can be generated for a "not copied" verdict | Host/agent target; exact URL list; work ID; expression-vs-function paragraph; preflight that blocks when not copied/no mark |
| **Host abuse** | URL; abuse type; description; evidence; contact | report, screenshots, ToS clause, manifest | None | Host detection; `notice-host-abuse.md`; plaintext body (AWS); CDN forwarding variant |
| **GitHub** | Repo URL; commit SHA; specific files; fork list; work ID; contact; good-faith; perjury; signature | source diff, file hashes, report, Witness | None | `notice-github.md`; file-level evidence; fork handling |
| **npm** | Package name/version; registry URL; files; publisher; work ID; contact; good-faith; perjury | package tarball hash, file diff, report | None | `notice-npm.md`; select npm in GitHub form |
| **Apple 5.2** | Your app name/ID/listing; first publication; suspect app name/ID/listing; screenshots; protectable expression; perjury; contact | screenshots, listing captures, report, Witness | Generic `notice-appstore-5.2.md` | App IDs/listing URLs; perjury line; "not function" section; short reviewer-facing summary |
| **Google Play** | Your package/listing; suspect package/listing; copyright or trademark basis; screenshots; contact | listing captures, screenshots, report | None | `notice-googleplay.md`; DMCA vs trademark route |
| **Chrome Web Store** | Extension ID/listing; impersonation/IP basis; screenshots; contact | listing captures, screenshots, report | None | `notice-chromewebstore.md`; DMCA tool link |
| **UDRP** | Complainant; trademark/registration; domain; registrar; confusing similarity; no rights/legitimate interests; bad faith; evidence | mark certificate, domain capture, copy evidence as exhibit | None | `udrp-checklist.md`; hide unless a trademark exists; fee/time warning |
| **DSA** | Explanation; exact URL(s); name/email; bona fide statement | report, screenshots, exact page captures | None | `notice-dsa-art16.md`; EU-only check; language note; Art. 17 statement-of-reasons request |
| **Marketplace** | Contact; work description; listing URL; good-faith; signature | listing capture, screenshots, report | None | `notice-marketplace.md`; platform-specific fields |
| **Direct letter** | Sender; recipient; work; conduct; demands; deadline; reservation of rights | report, Witness, manifest | None | `cease-and-desist.md` + `preservation-letter.md`; lawyer-review banner |

### 5.4 Draft templates: fields and wording

#### DMCA §512(c)(3)

```
To: [designated agent name], [host legal name], [address], [email]

Re: Notice of claimed infringement under 17 U.S.C. §512(c)(3)

1. I am the owner, or an agent authorized to act on behalf of the owner, of the
   copyright in the work identified below.

2. The copyrighted work is [title/type], first published on [date] at [original URL].
   [Registration number, if any.] A timestamped record of the work as it stood,
   digest [witness digest] (bundle [id]), is attached as witness-[id].json.

3. The infringing material is at:
   - [exact URL 1]
   - [exact URL 2]
   [For each: what is copied — code, text, images, selection/arrangement.]

4. The evidence:
   - Tripwire mark [mark] found at [where], served to session [session] on [date].
   - Visual comparison: [n] of [m] screens at pHash distance [..] (0 identical,
     32 unrelated); screenshots attached.
   - Structure comparison: [..]% accessibility-tree overlap.
   - [Do not say "overall similarity 48%" unless the verdict is "copied".]

5. I have a good faith belief that the use of the material described above is not
   authorized by the copyright owner, its agent, or the law.

6. I swear, under penalty of perjury, that the information in this notice is
   accurate and that I am the copyright owner or am authorized to act on the
   owner's behalf.

7. Contact: [name], [address], [phone], [email].
Signature: [signature]
Date: [date]

Attachments: report.html, report.json, tripwire-hits.json,
tripwire-ledger.jsonl (if any), witness-[id].json, capture-manifest.json.
```

Preflight: recipient is a designated agent; at least one exact suspect URL; work identified; sender legal name/address/phone/email; good-faith and perjury statements checked; verdict is `copied` or a Tripwire hit exists; no "no copying found" text; PII redacted; publication warning acknowledged.

#### Host abuse (non-DMCA)

```
To: [host abuse team / form]
Subject: Abuse report — [domain] — [copyright / impersonation / ToS]

URL(s): [exact]
What is hosted: [description]
Why it violates your terms: [ToS clause / copyright]
Evidence: [report.html, screenshots, manifest]
Contact: [name, email]
```

For a CDN: "I believe the origin host is [host] at [origin IP]. Please forward this report to the origin host and the site operator; I understand you may not host the content." Cite Cloudflare's own process.

#### GitHub

```
To: GitHub copyright claims form
Repository: https://github.com/[owner]/[repo]
Commit: [sha]
Files: [paths]
Forks: [list or "I have reviewed the forks listed in the attached manifest"]
Work: [title/type/original URL/first publication]
Evidence: [file diff, hashes, report, Witness]
Statements: good faith; accuracy/perjury; signature
```

Note: GitHub publishes notices at `github.com/github/dmca` and gives the user ~1 business day to edit; forks are not automatically disabled.

#### npm

```
To: GitHub copyright form, select "npm"
Package: [name]@[version]
Registry URL: https://www.npmjs.com/package/[name]
Files: [paths in the tarball]
Publisher: [name]
Work/evidence/statements: same as DMCA
```

#### Apple 5.2

```
To: App Store dispute form (Apple Legal)
Your app: [name], App Store ID [id], listing [URL], first published [date]
Suspect app: [name], App Store ID [id], listing [URL]
Guideline 5.2: the suspect reproduces [protectable expression: UI composition,
artwork, text, data selection], not merely the idea/function.
Evidence: [screenshots of both listings and both apps, report, Witness]
I represent, under penalty of perjury, that I am the rights holder or authorized
to act for the rights holder.
Contact: [name, email, Apple ID]
```

#### Google Play

```
To: Google Play copyright procedures / IP form
Your app: [package], listing [URL]
Suspect app: [package], listing [URL]
Basis: copyright [works] / trademark [registration]
Evidence: [listing captures, screenshots, report]
Contact: [name, email]
```

#### Chrome Web Store

```
To: Google DMCA tool / Chrome Web Store policy report
Extension: [name], ID [id], listing [URL]
Basis: copyright / impersonation (same name, icon, screenshots)
Evidence: [listing captures, screenshots, report]
Contact: [name, email]
```

#### UDRP checklist

```
Complainant: [name]
Mark: [word/logo], registration [number], goods/services [classes]
Domain: [domain], registrar [registrar]
1. Identical/confusingly similar: [why]
2. No rights or legitimate interests: [why; respondent's use]
3. Registered and used in bad faith: [which UDRP 4(b) factor; evidence]
Exhibits: mark certificate; domain WHOIS; site captures; copy evidence;
         correspondence; any offer to sell.
Fee: USD 1,500 (1-5 domains, single panel). Time: ~2 months.
Warning: UDRP is a trademark remedy, not a copyright remedy.
```

#### DSA Art. 16

```
To: [host] notice-and-action mechanism
1. Explanation: the content at the URL(s) below infringes copyright in [work].
   [Specific facts; why the use is not authorized.]
2. Exact location: [URL 1], [URL 2], [additional identifiers].
3. Notifier: [name], [email].
4. I confirm my bona fide belief that the information and allegations in this
   notice are accurate and complete.
Request: please confirm receipt and notify me of your decision, including the
statement of reasons under Article 17.
```

#### Marketplace

```
To: [platform copyright agent/form]
Contact: [name, address, phone, email]
Work: [description, original URL]
Infringing listing: [URL]
Good faith: I believe the use is unauthorized.
Signature: [signature]
```

#### Cease and desist / preservation

```
To: [copier/company]
Re: Unauthorized copying of [work]; preservation of evidence

I represent [owner]. The work is [description], first published [date].
Your [site/app/repo] at [URL] reproduces [specific expression].
Demand: cease and desist; remove/disable the material by [date]; preserve all
logs, deployments, repository history, and account data; confirm compliance.
This letter is not a complete statement of rights; all rights are reserved.
[Lawyer review required before sending.]
```

### 5.5 Signals that matter, by channel

| Channel | Strongest signals | Weak/irrelevant signals | Why |
|---|---|---|---|
| DMCA | Tripwire mark + session + ledger; exact copied code/text/images; Witness predates; exact URL | Generic "48% similar"; a11y score alone; AI summary | Host checks completeness and location, not merit |
| Host abuse | URL; ToS clause; repeated conduct; exact bytes | Legal argument; damages | Trust & safety acts on policy, not courts |
| GitHub/npm | Exact files; commit; license mismatch; fork list | Whole-app screenshots | The repo/package is the unit |
| UDRP | Trademark; confusing domain; bad-faith factor; no legitimate use | Copyright similarity alone | UDRP is trademark-only |
| Apple/Google/Chrome | Listing metadata; side-by-side screenshots; 5.2/IP policy; perjury | A 40-page report | Reviewers need a short, factual claim |
| Product Hunt/marketplace | Listing URL; work description; good faith; signature | Host-level evidence | The platform removes a listing, not a site |
| DSA | Exact URL; explanation of illegality; name/email; bona fide statement | General "they copied us" | Art. 16 requires precision |
| Court | Chain of custody; hashes; timestamps; Witness; damages | A similarity score alone | The legal test is expression + copying + damages |

### 5.6 Preflight rules (the part that prevents damage)

1. **Do not generate a DMCA draft when the verdict is not copied and there is no Tripwire hit.** Generate an "evidence insufficient" memo and a next-action list instead.
2. **Do not say "0 Tripwire hits" without a canary-coverage line.** If the original had no marks at capture time, say "no marks existed at capture"; if the suspect had no source folder, say "only live responses were decoded".
3. **Require at least one exact suspect URL per notice.** The report's `Suspect.URL` is a start; the captured steps are the list.
4. **Identify the work, not just the app.** Name, type, original URL, first publication, registration (if any), Witness digest.
5. **Never prefill the sender's legal name, address, phone, email or signature.** Those are the user's statements under penalty of perjury.
6. **Check the recipient type.** Designated agent for DMCA; abuse team for ToS; registrar for UDRP; app review for 5.2; Art. 16 mechanism for DSA.
7. **Detect CDN vs host.** If Cloudflare/Fastly/Akamai is in front, generate a forwarding cover letter and, if known, the origin host/IP.
8. **Hide UDRP unless a trademark exists.** A copyright-only UDRP is a wasted fee.
9. **Hide DSA unless the recipient is an EU hosting intermediary.** It does not apply to the copier's own site.
10. **Redact personal data the channel does not need.** IP addresses, user agents, emails, names of third parties.
11. **Warn about publication.** GitHub and Netlify may publish the notice; Netlify may share it with Lumen.
12. **Warn about the counter-notice.** 10–14 business days; the content may come back unless a court action is filed.
13. **Log what was sent.** Notice ID, channel, recipient, sent at, pack hash, response, deadline, outcome.
14. **Do not auto-send.** The product's own anti-goal is "auto-sending takedowns"; keep it.

### 5.7 Notice tracking

A simple `notice-log.json` turns Lineup from a report generator into a case file:

```json
{
  "notices": [
    {"id": "n-1", "report_id": 17, "channel": "dmca", "recipient": "dmca@vercel.com",
     "sent_at": "2026-12-10T10:00:00Z", "pack_sha256": "...", "status": "sent",
     "response": null, "deadline": "2026-12-24", "outcome": null}
  ]
}
```

The user needs to know: did the host confirm receipt? Did the copy go down? Did a counter-notice arrive? Did the 10–14 day window pass? Without this, the evidence pack is a one-shot demo.

---

## 6. Legal limits and disclaimers

Lineup is not a law firm. Every notice should carry a banner like the existing one ([`pack.go:23-25`](../../../internal/lineup/pack.go)) and a plain-language limits section.

### 6.1 What the product must say

- **"This is not legal advice."** No attorney-client relationship; laws vary by country and state.
- **"Similarity is not infringement."** A score measures pixels and structure; it does not decide originality, fair use, or substantial similarity.
- **"A Tripwire hit proves a mark traveled; it does not prove who copied what."** It is strong evidence of copying, not a verdict.
- **"You sign the notice."** The sender is responsible for the good-faith and perjury statements. 17 U.S.C. §512(f) allows damages for knowing material misrepresentation.
- **"A counter-notice can restore the content."** The host may put it back in 10–14 business days unless you file a court action.
- **"UDRP is a trademark remedy."** It is not available for copyright alone; the fee is USD 1,500 for 1–5 domains and the case takes about 2 months.
- **"App stores decide."** Apple/Google are not courts; 5.2 is a review guideline, not a statute.
- **"DSA is for intermediaries."** It does not apply to the copier's own site and does not replace copyright law.
- **"The pack may contain personal data."** IP addresses and user agents can be personal data; redact what the channel does not need and retain only as long as necessary.
- **"Do not access what you are not allowed to access."** Public pages only; no auth bypass, no disruption, no DoS; respect robots and terms.
- **"Do not publish accusations."** A public claim that someone is a copier can be defamatory if wrong; keep notices private and factual.
- **"The AI judge is a lead, not proof."** A model's opinion is not an expert report; verify every cited element.

### 6.2 Specific legal limits

| Limit | What it means | Source |
|---|---|---|
| Idea/function not protected | A clone of the same function is not infringement | [17 U.S.C. §102(b)](https://www.law.cornell.edu/uscode/text/17/102); [Google v. Oracle](https://www.supremecourt.gov/opinions/20pdf/18-956_d18f.pdf) |
| Facts not protected | Copied data rows may not be copyrightable | [Feist](https://www.oyez.org/cases/1990/89-1909) |
| Fair use | Even substantial copying can be fair | [Google v. Oracle](https://www.supremecourt.gov/opinions/20pdf/18-956_d18f.pdf) |
| Trade dress needs secondary meaning | A functional UI is hard to protect | [Wal-Mart v. Samara](https://www.oyez.org/cases/1999/99-150); [15 U.S.C. §1125(a)(3)](https://www.law.cornell.edu/uscode/text/15/1125) |
| Database right is narrow | Investment in creating data does not count | [BHB v. William Hill](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:62002CJ0203); [EPRS](https://www.europarl.europa.eu/RegData/etudes/BRIE/2021/694232/EPRS_BRI(2021)694232_EN.pdf) |
| No US database right | US relies on copyright/contract/trade secret | [Feist](https://www.oyez.org/cases/1990/89-1909) |
| Contract can restrict use | Even unprotected data can be contract-bound | [Ryanair v. PR Aviation](https://www.europarl.europa.eu/RegData/etudes/BRIE/2021/694232/EPRS_BRI(2021)694232_EN.pdf) |
| Public scraping is not automatically a breach | *Meta v. Bright Data* rejected the contract claim | [order](https://www.govinfo.gov/content/pkg/USCOURTS-cand-3_23-cv-00077/pdf/USCOURTS-cand-3_23-cv-00077-7.pdf) |
| §512(f) misrepresentation | Bad-faith notices carry damages | [17 U.S.C. §512(f)](https://www.law.cornell.edu/uscode/text/17/512) |
| Counter-notice | Content can return in 10–14 business days | [17 U.S.C. §512(g)(2)](https://www.law.cornell.edu/uscode/text/17/512) |
| UDRP is trademark-only | Copyright alone cannot support it | [WIPO Guide](https://www.wipo.int/amc/en/domains/guide/) |
| App store discretion | Reviewers decide; no damages | [Apple 5.2](https://developer.apple.com/app-store/review/guidelines/) |
| DSA is intermediary-only | Own-site copies are outside Art. 16 | [DSA Art. 6, 16](https://eur-lex.europa.eu/eli/reg/2022/2065/oj/eng) |
| GDPR | IP/UA can be personal data; minimize | [GDPR](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng) |
| CFAA | Public pages only; no unauthorized access | [18 U.S.C. §1030](https://www.law.cornell.edu/uscode/text/18/1030) |
| Defamation | Do not publish accusations without proof | `[INFERENCE]` general law |
| AI evidence | Model opinion is not a fact | `[INFERENCE]`; see [FRE 702](https://www.law.cornell.edu/rules/fre/rule_702) for expert testimony |

### 6.3 Suggested disclaimer block

```
Lineup produces evidence and draft notices, not legal advice. It does not decide
whether a work is protected, whether a use is fair, or whether a copy is
infringing. A similarity score is a measurement, not a legal conclusion. You are
responsible for every statement you sign, including the good-faith and perjury
statements. Sending a notice you cannot support can create liability under
17 U.S.C. §512(f). A counter-notice may restore the content in 10–14 business
days unless you file a court action. This pack may contain personal data; redact
what the recipient does not need. Have a lawyer review any notice before sending.
```

---

## 7. Ordered recommendation for a solo developer

The order matters more than the list. Fix the lie on the screen first; then make the notice complete; then make the evidence verifiable; then add channels; only then add more detection.

### P0 — before the demo / next 1–3 days

| # | Build | Why first | Effort | Acceptance test |
|---|---|---|---|---|
| 1 | **Verdict honesty + canary coverage** | The current 48%/"No copying found" pair is the first thing a user sees, and the pack's DMCA draft contradicts itself | S (1 day) | The 48% report no longer produces a DMCA draft; the screen shows visual vs structure separately; a 0-hit report says whether marks existed at capture |
| 2 | **Evidence strength + next action** | Users do not know what to do after "not copied"; the report must end in an action | S (1 day) | Every report has a strong/medium/weak label, a "what this proves" paragraph, and one next action |
| 3 | **Channel notice compiler + preflight** | This is the actual "help me act" feature; DMCA + host abuse + Apple 5.2 covers most cases | M (2–3 days) | User picks a channel, sees required/missing fields, fixes them, downloads a ready-to-send draft |
| 4 | **Evidence integrity** | A host or lawyer will ask "how do I know this is real?"; the current zip has no manifest/hash/time | M (1–2 days) | A third party can verify the pack without Sentinel; tampering is detected; an RFC 3161 token and an archive URL are present |
| 5 | **Redaction + disclaimers** | The pack includes IP/UA and legal statements; sending it unredacted is a privacy and liability problem | S (1 day) | Pack has a redaction checklist, a PII warning, and the disclaimer block |

**P0-1 details.** Change the verdict card to show three rows: visual similarity (e.g. "4 of 5 screens at pHash 2/2/4/6; 89% visual"), structure ("21% a11y overlap"), and marks ("0 hits; no canaries existed at capture"). Keep the blended number as a secondary "overall" line. Change the summary from "the two apps differ (48% similar)" to "the screens look near-identical; the DOM structure differs; no marks were available at capture". If the verdict is not copied, replace the DMCA draft with a memo: "This is not yet a takedown; here is what would make it one."

**P0-3 details.** The compiler is a form, not a language model. Each channel declares its required fields and attachments. The user fills the legal blanks. Lineup preflights and shows the missing list. The draft is always a file the user reviews; the send button is the user's email client.

**P0-4 details.** Reuse `internal/evidence`'s manifest/signature machinery rather than inventing a second format. Add an RFC 3161 request over the manifest digest. Add a Save Page Now capture for the suspect URL. Add raw HTML/HAR artifacts. Add a `verify` script that checks hashes and the signature.

### P1 — next 3–7 days

| # | Build | Why | Effort | Acceptance |
|---|---|---|---|---|
| 6 | **Host/CDN detection + designated-agent lookup + notice tracking** | Sending to the right actor is the difference between removal and silence | M (2 days) | Lineup names the host/CDN and the correct channel; the notice log tracks sent/response/deadline |
| 7 | **Code/data evidence for source folders** | A URL-only report misses the strongest evidence: exact files and data rows | M (3–5 days) | A folder clone shows file-level matches (Dolos/JPlag-style) and data canary rows, with hashes |
| 8 | **App store / Chrome / Product Hunt / DSA templates** | These are the channels a real indie app faces | M (2–3 days) | Each channel has a draft with its required fields and a preflight |
| 9 | **Nightscope → Lineup capture** | The copy may disappear before the user acts; capture at detection | S (1 day) | A Nightscope alert opens Lineup with a preserved snapshot and a timestamp |

### P2 — after the hackathon

| # | Build | Why | Effort |
|---|---|---|---|
| 10 | **UDRP/trademark workflow** | Only for users with a mark; different legal right | M |
| 11 | **Court-ready evidence** (qualified timestamp, notary, declaration, FRE 902 certification) | Litigation is a different customer | M |
| 12 | **Brand-protection integrations** (APIs / managed takedowns) | Enterprise users already pay for this; not the solo-dev wedge | L |

### What not to build yet

- A better similarity metric. The current metric is good enough to triage; the missing piece is the action.
- A general-purpose internet crawler. Nightscope does search; Lineup compares a known suspect.
- Auto-sending. The design doc's anti-goal is right; keep the human in the loop.
- A full legal research assistant. The value is the notice and the evidence, not a chatbot.
- A UDRP complaint generator. It is a different right and a different fee; a checklist is enough.

---

## 8. Market tools: what exists, what it does, what it misses

### 8.1 Website/content copy detection

| Tool | What it does | What it does not do | Relevance |
|---|---|---|---|
| **Copyscape** | Web plagiarism search, Copysentry monitoring, API; finds copies of text content ([Copyscape](https://www.copyscape.com/)) | Code, UI, data, app logic; legal notices; evidence chain | A useful comparison for "find copies of my text", not a clone-detection product |
| **Sitechecker** | SEO/audit crawler: rankings, technical audit, content-change monitoring, AI visibility ([Sitechecker](https://sitechecker.pro/)) | Copy detection; visual similarity; code similarity | The user's list included it, but it is an SEO tool, not a clone detector; do not market it as one |
| **BrandShield** | AI brand protection: phishing, impersonation, counterfeits, marketplace, social, AI platforms; managed enforcement ([BrandShield](https://www.brandshield.com/)) | Code/UI clone comparison; self-serve evidence pack | Enterprise, managed, demo-led; the high end of the market |
| **Red Points** | AI brand protection: counterfeits, fake sites, impersonation, piracy, gray market; unlimited removals; managed ([Red Points](https://www.redpoints.com/)) | Code similarity; local-first | Enterprise, managed; shows the "unlimited takedowns" expectation |
| **Doppel** | Digital risk protection, phishing, impersonation, social engineering; agentic takedowns ([Doppel](https://www.doppel.com/)) | Code/UI clone comparison | Enterprise; adjacent to impersonation, not app cloning |
| **Bolster** | Phishing/fraud/brand impersonation detection and takedown; threat graph ([Bolster](https://bolster.ai/)) | Code/UI clone comparison | Enterprise; managed takedowns |
| **Netcraft** | Phishing/fraud detection and takedown; domain takedown service ([Netcraft](https://www.netcraft.com/platform/threat-detection-and-takedown)) | Code/UI clone comparison | Enterprise; takedown-heavy |
| **Memcyco** | Digital impersonation protection, fake-site detection, ATO prevention, real-time victim visibility ([Memcyco](https://www.memcyco.com/)) | Code/UI clone comparison | Enterprise; impersonation/fraud, not app cloning |

The gap: these are **managed brand-protection services** for large brands. They do not help an indie developer prove *their app* was cloned, and they do not produce a local, signed evidence pack. That is Lineup's wedge.

### 8.2 Code similarity

| Tool | What it does | License / limits | Relevance |
|---|---|---|---|
| **MOSS** | Measure of Software Similarity; token-based; supports many languages; highlights matching passages ([MOSS](https://theory.stanford.edu/~aiken/moss/)) | Free for non-commercial use; 100 submissions/day; results deleted after ~14 days; submitted code accessible via the result URL ([MOSS](https://theory.stanford.edu/~aiken/moss/)) | Good for a one-off comparison; not for a product that must keep evidence |
| **JPlag** | Pairwise source-code plagiarism/collusion detection; many languages; local; no upload ([JPlag](https://github.com/jplag/JPlag)) | GPLv3; Java; CLI/API | Strong candidate for source-folder evidence; local-first fits Sentinel |
| **Dolos** | Language-agnostic source-code plagiarism detection; web app, CLI, JS library; tokenization/fingerprinting ([Dolos docs](https://dolos.ugent.be/docs)) | MIT; web/CLI/library | Strong candidate for JS/TS/Go folder comparison; embeddable |
| **SourcererCC** | Token-based clone detection at scale; file/method/statement granularity; many languages ([SourcererCC](https://github.com/Mondego/SourcererCC)) | GPLv3; Java; heavier setup | Good for large repos; overkill for a single clone |

Lineup currently does pHash + a11y + Tripwire, not code similarity ([`lineup.go:223-325`](../../../internal/lineup/lineup.go)). A source-folder suspect is decoded by Tripwire but not compared file-by-file. Adding Dolos or JPlag would give the DMCA/GitHub notice the exact files and lines it needs.

### 8.3 Visual and structural similarity

| Technique | What it does | Limits | Relevance |
|---|---|---|---|
| **Perceptual hashing (pHash/dHash/aHash/wHash)** | Hash an image so near-identical images have small Hamming distance ([imagehash](https://github.com/JohannesBuchner/imagehash)) | Sensitive to crops/rotation; not semantic; not a legal measure | Lineup already uses pHash; keep it as a triage signal |
| **DOM/accessibility-tree diff** | Compare structure, roles, names, depth | Different frameworks produce different DOM; a clone can look identical with a different tree | Lineup's a11y Jaccard is this; it should be shown separately, not blended 50/50 |
| **Visual regression tools** (Percy, BackstopJS, Playwright screenshots) | Compare screenshots across builds | Built for regression, not copy detection; no provenance | Useful capture machinery, not a product |

### 8.4 Data watermark attribution

| Technique | What it does | Limits | Relevance |
|---|---|---|---|
| **Canary/trap records** | Insert a unique row/value that only the original serves; find it in the copy | The clone must reproduce the data; an agent may drop "junk" rows; a determined copier can filter | Tripwire's data-first approach; the repo's own v3 design measured 0/12 marks surviving real agent clones before the data-first redesign ([tripwire-v3-design](2026-12-08-tripwire-v3-design.md)) |
| **Relational data watermarking** | Embed a secret pattern in numeric/text data; detect it later ([Agrawal & Kiernan, VLDB 2002](https://www.vldb.org/conf/2002/S05P03.pdf)) | Robustness vs. utility; needs many rows; can be removed by aggregation | The academic basis for "the data itself can carry proof" |
| **Honeytokens/canarytokens** | Fake credentials/URLs that phone home when used ([Canarytokens](https://github.com/thinkst/canarytokens)) | Detects access, not copying; not for public app data | Adjacent; useful for secrets/API keys, not UI clones |

The practical lesson from the repo's own bench: **marks in code/text are fragile; marks in data the clone must reproduce are stronger.** The Lineup notice should lead with a data mark + session + ledger when it has one, and say "no mark" when it does not.

---

## 9. Source list

### Statutes, regulations, cases

- 17 U.S.C. §512 — https://www.law.cornell.edu/uscode/text/17/512
- 17 U.S.C. §102 — https://www.law.cornell.edu/uscode/text/17/102
- 17 U.S.C. §1202 — https://www.law.cornell.edu/uscode/text/17/1202
- 17 U.S.C. §412 — https://www.law.cornell.edu/uscode/text/17/412
- 15 U.S.C. §1125 — https://www.law.cornell.edu/uscode/text/15/1125
- 18 U.S.C. §1030 — https://www.law.cornell.edu/uscode/text/18/1030
- FRE 902 — https://www.law.cornell.edu/rules/fre/rule_902
- FRE 702 — https://www.law.cornell.edu/rules/fre/rule_702
- U.S. Copyright Office, DMCA Designated Agent Directory — https://www.copyright.gov/dmca-directory/
- DSA Regulation (EU) 2022/2065 — https://eur-lex.europa.eu/eli/reg/2022/2065/oj/eng
- eIDAS Regulation (EU) 910/2014 — https://eur-lex.europa.eu/eli/reg/2014/910/oj/eng
- Database Directive 96/9/EC — https://eur-lex.europa.eu/eli/dir/1996/9/oj/eng
- Software Directive 2009/24/EC — https://eur-lex.europa.eu/eli/dir/2009/24/oj/eng
- GDPR — https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng
- ICANN UDRP — https://www.icann.org/en/contracted-parties/consensus-policies/uniform-domain-name-dispute-resolution-policy/uniform-domain-name-dispute-resolution-policy-01-01-2020-en
- WIPO UDRP Guide — https://www.wipo.int/amc/en/domains/guide/
- *Google LLC v. Oracle America* — https://www.supremecourt.gov/opinions/20pdf/18-956_d18f.pdf
- *Feist v. Rural Telephone* — https://www.oyez.org/cases/1990/89-1909
- *Wal-Mart v. Samara* — https://www.oyez.org/cases/1999/99-150
- *Tetris Holding v. Xio* — https://www.govinfo.gov/content/pkg/USCOURTS-njd-3_09-cv-06115/pdf/USCOURTS-njd-3_09-cv-06115-0.pdf
- *Spry Fox v. 6Waves* — https://arstechnica.com/gaming/2012/10/legal-landscape-gets-tougher-for-blatant-game-clones
- *BHB v. William Hill* — https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:62002CJ0203
- *Football Dataco v. Yahoo* — https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:62010CJ0604
- *Meta v. Bright Data* order — https://www.govinfo.gov/content/pkg/USCOURTS-cand-3_23-cv-00077/pdf/USCOURTS-cand-3_23-cv-00077-7.pdf
- TechCrunch, Meta drops Bright Data suit — https://techcrunch.com/2024/02/26/meta-drops-lawsuit-against-web-scraping-firm-bright-data-that-sold-millions-of-instagram-records
- EPRS, Revision of Directive 96/9/EC — https://www.europarl.europa.eu/RegData/etudes/BRIE/2021/694232/EPRS_BRI(2021)694232_EN.pdf

### Hosts, platforms, app stores

- Vercel DMCA policy — https://vercel.com/legal/dmca-policy
- Vercel abuse form — https://vercel.com/abuse
- Netlify DMCA policy — https://www.netlify.com/dmca/
- Netlify DMCA submit guide — https://www.netlify.com/dmca-submit/
- Cloudflare abuse approach — https://www.cloudflare.com/trust-hub/abuse-approach/
- Cloudflare abuse form — https://abuse.cloudflare.com/
- AWS abuse reporting — https://repost.aws/knowledge-center/report-aws-abuse
- AWS abuse form — https://support.aws.com/#/contacts/report-abuse
- AWS DMCA notice — https://repost.aws/knowledge-center/submit-dmca-notice
- GitHub DMCA policy — https://docs.github.com/en/site-policy/content-removal-policies/dmca-takedown-policy
- GitHub copyright form — https://github.com/contact/dmca
- npm DMCA policy — https://docs.npmjs.com/policies/dmca
- Apple App Review Guidelines 5.2 — https://developer.apple.com/app-store/review/guidelines/
- Apple dispute forms — https://www.apple.com/legal/intellectual-property/dispute-forms/
- Google Play IP policy — https://support.google.com/googleplay/android-developer/answer/9888072
- Google copyright procedures — https://support.google.com/legal/troubleshooter/1114905
- Chrome Web Store IP policy — https://developer.chrome.com/docs/webstore/program-policies/impersonation-and-intellectual-property
- Product Hunt copyright help — https://help.producthunt.com/en/articles/2792021-what-if-i-see-something-on-product-hunt-that-infringes-my-copyright
- Product Hunt Copyright Dispute Policy — https://www.producthunt.com/copyright-dispute

### Evidence and tools

- RFC 3161 — https://www.rfc-editor.org/rfc/rfc3161
- Internet Archive Wayback API — https://archive.org/help/wayback_api.php
- archive.today — https://archive.ph/
- NIST SP 800-86 — https://csrc.nist.gov/pubs/sp/800/86/final
- MOSS — https://theory.stanford.edu/~aiken/moss/
- JPlag — https://github.com/jplag/JPlag
- Dolos — https://dolos.ugent.be/docs
- SourcererCC — https://github.com/Mondego/SourcererCC
- Copyscape — https://www.copyscape.com/
- Sitechecker — https://sitechecker.pro/
- BrandShield — https://www.brandshield.com/
- Red Points — https://www.redpoints.com/
- Doppel — https://www.doppel.com/
- Bolster — https://bolster.ai/
- Netcraft — https://www.netcraft.com/platform/threat-detection-and-takedown
- Memcyco — https://www.memcyco.com/
- imagehash — https://github.com/JohannesBuchner/imagehash
- Canarytokens — https://github.com/thinkst/canarytokens
- Agrawal & Kiernan, Watermarking Relational Databases — https://www.vldb.org/conf/2002/S05P03.pdf

---

## 10. Repo references

- `internal/lineup/lineup.go:186` — `Run`: capture, score, decode, store.
- `internal/lineup/lineup.go:420-473` — `verdictOf`: weights, threshold, `Copied`.
- `internal/lineup/lineup.go:499-545` — `summaryOf`: what the report says in one line.
- `internal/lineup/lineup.go:151-168` — `ledgerPaths`: local + remote ledgers.
- `internal/lineup/pack.go:23-25` — draft banner.
- `internal/lineup/pack.go:34-100` — `EvidencePack`: the pack files.
- `internal/lineup/pack.go:349-382` — DMCA draft.
- `internal/lineup/pack.go:384-414` — App Store 5.2 draft.
- `internal/lineup/pack.go:416-462` — `evidenceLines`: marks, pHash, verdict.
- `internal/evidence/pack.go:1-15` — what the signed pack proves and does not.
- `internal/evidence/pack.go:161` — `Build`.
- `internal/evidence/verify.go:39` — `Verify`: items, chain, signature.
- `cmd/sentinel-vantage/core.go:1748-1930` — Lineup routes (`run`, `reports`, `report`, `shot`, `export`).
- `cmd/sentinel-vantage/frontend/src/screens/Lineup.tsx:820-845` — past reports list.
- `cmd/sentinel-vantage/frontend/src/screens/Lineup.tsx:906-946` — verdict card and badges.
- `docs/superpowers/specs/2026-12-08-tripwire-v3-design.md:1-12` — measured 0/12 marks surviving real agent clones; the case for data-first marks.
- `docs/superpowers/specs/2026-12-05-sentinel-design.md` — hard limits, anti-goals, names.
- `plans/lead/03-lineup.md` — Lineup build notes and pass test.

---

## 11. Decisions this research cannot make for you

These are product/legal decisions for the user, not findings:

1. **Is Lineup free or Overclock-only?** The design doc puts Lineup in Overclock (~$9/mo) and the entitlement test expects a 402 on a free install ([`entitlement_test.go:69`](../../../cmd/sentinel-vantage/entitlement_test.go)). If it is paid, the notice compiler is a paid feature; if free, it is the wedge.
2. **Does the user have a trademark?** UDRP and trademark notices should be hidden unless they do; the product should ask once.
3. **Which jurisdictions matter?** US DMCA is the default; EU DSA and database right only if the user or the host is in the EU/UK.
4. **Send or hand off?** A solo developer may prefer "download the pack and send it yourself" over any in-app send. The design doc's anti-goal already says no auto-send.
5. **How much personal data is acceptable?** The pack can include IP/UA for attribution; the notice usually does not need it. The default should be redact.
6. **Do you want to integrate a brand-protection vendor?** That is a different business model (managed takedowns) and a different customer (enterprise). The solo-dev wedge is self-serve evidence + notices.

The shortest path to "fully functional, not a demo" is: **make the report honest, make the notice complete, make the evidence verifiable, and make the next action obvious.** Everything else is a channel add-on.
