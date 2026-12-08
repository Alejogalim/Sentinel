# Dragnet rules

Dragnet reads a scanned folder or bundle and reports what a copier could take
without asking. Every finding has one of six categories, a severity, redacted
evidence, and a fix. Categories:

| Category | Meaning |
|---|---|
| `secret` | A credential, key, token or connection string shipped in code or a file |
| `logic_in_client` | Business logic that runs in the browser and can be copied |
| `sourcemap` | A production sourcemap that exposes original source |
| `endpoint_map` | API routes the bundle reveals |
| `prompt_leak` | A system prompt embedded in shipped code |
| `debug_artifact` | Console and debugger statements left in a production bundle |

Severities are `critical`, `high`, `medium` and `low`. A scan reports two
numbers: **Exposure** (0 to 100, how much a copier could take) and **Score**,
which is 100 minus Exposure. See Scoring below.

## Secrets

Named rules match a provider's key format and are the strongest signal. Each
rule has a fixed severity. A rule with a grade check can drop or demote a hit
whose value does not look like a real credential.

| Rule | Severity |
|---|---|
| Anthropic API key | Critical |
| OpenRouter API key | Critical |
| OpenAI-style API key | Critical |
| Groq API key | Critical |
| Perplexity API key | Critical |
| xAI API key | Critical |
| Replicate API token | Critical |
| Hugging Face token | Critical |
| Supabase secret key | Critical |
| Supabase access token | High |
| AWS access key | Critical |
| AWS temporary access key | High |
| AWS secret access key | Critical |
| GCP service account key | Medium |
| Google OAuth client secret | High |
| Google OAuth refresh token | High |
| Google API key | Medium |
| Stripe secret key | Critical |
| Stripe test key | Medium |
| Stripe webhook secret | High |
| Sentry auth token | High |
| GitHub token | Critical |
| GitHub app token | Medium |
| GitLab token | Critical |
| Slack token | Critical |
| Chat webhook URL | High |
| Twilio auth token | Critical |
| Twilio API key | Medium |
| SendGrid API key | Critical |
| Mailgun API key | High |
| Private key | Critical |
| Database URL | High |
| Basic-auth URL | Medium |
| npm token | Critical |
| npm auth token | Critical |
| Mapbox secret token | High |
| Algolia admin key | High |
| Shopify access token | High |
| DigitalOcean token | High |
| Databricks token | High |
| age secret key | High |
| JSON Web Token | Medium |
| Credential assignment | High (code only) |

`Credential assignment` matches a name such as `apiKey` or `password` followed
by a literal that looks like a value, not an identifier, path or prose. It is
skipped in documentation, because docs write names and example values.

Other secret sources:

- Unnamed literals with high entropy are reported when no named rule has
  already claimed the line, so one credential is never reported twice.
- Public-shape values (a publishable key, a placeholder) are never reported.
- Public-prefixed env variables (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, and so on)
  holding a secret-like name are reported as `secret` with High severity when
  set to a real value in an env file, or when referenced in code.
- A browser call to an AI provider with a key in the file is reported as a
  critical `secret`. The same credential line is not reported twice.
- Sensitive files (`.env`, `.npmrc`, Terraform state, SQL dumps, archives) are
  reported as `secret` at Critical or High.

Scope:

- Lockfiles (`package-lock.json`, `yarn.lock`, `go.sum`, and similar) are never
  scanned for secrets: digests look like keys.
- Files under test, fixture, mock, example, story or template paths keep their
  secret findings, one severity step lower, with a note in the reason that the
  value must still be checked.

## Logic in client

Business logic is read from client code only: `.js`, `.jsx`, `.ts`, `.tsx`,
`.mjs`, `.cjs`, `.vue`, `.svelte`, `.html`, and bundles fetched from a URL.
Server code is not checked. Data files are not checked for logic; only the dataset rule below reads them.

`entitlement.client` is a Medium `logic_in_client` finding for a plan or licence
check that steers client code. A plan table counts when at least two plans each
carry at least two limit values (`maxProjects`, `requestsPerDay`, and similar);
price tables do not count. A plan gate (`isPro`, `plan === 'pro'`, `tier >= 2`,
`.entitlements`) or a licence-key pattern check counts when it steers a
conditional and feature code follows within ten lines. A key check whose
following lines only set a form error or message is validation and does not
count. Test and example paths are skipped.

`dataset.embedded` is a Low `logic_in_client` finding for an embedded record
table: a file of at least 100 KiB with an array of at least 200 object literals,
90% of them one shape. It is Medium at 1000 records or 512 KiB. There is one
finding per file. Evidence gives the record count and field names, never values.
Test, example, locale, lockfile, sourcemap and GeoJSON files are skipped. Its
atoms are of kind `logic`, so the half-hit rule for logic atoms applies to them.

## Sourcemaps

A `//# sourceMappingURL=` pointer to a file is a High `sourcemap` finding. On a
URL scan the map the pointer names is fetched. If it embeds original sources,
the finding becomes `sourcemap.recoverable` (High); if it only lists files, it
becomes `sourcemap.layout` (Medium). If the map cannot be fetched the pointer
finding stays. An inline `data:` map is not reported here; the exposure check
reads it and reports what it contains.

## Endpoints

`endpoint_map` lists the routes a bundle reveals as one finding. Severity is
Medium when a route has a sensitive path segment, Low otherwise. Sensitive
segments are `admin`, `internal`, `debug`, `export`, `secret`, `billing`,
`actuator`, `swagger`, and any segment starting with `__`. Matching is per path
segment, so `/api/adminpanel` is not sensitive and `/api/admin/users` is.

## Prompts

A `prompt_leak` finding needs a role line ("You are ...", "You act as ...") and
an instruction cue on that line or a neighbouring one (`never`, `always`,
`must`, `do not`, `respond`, `answer`, `only`, a prompt or system identifier, or
`role: 'system'`). Interface copy that states a status ("You are offline") is
never a prompt. Data and translation files (`.json`, `.yaml`, `.yml`, `.po`) and
locale files are not checked.

The line rule reports as `prompt.role`. Four shape rules read a system prompt
passed to a model API, where the instructions may sit anywhere in the block:
`prompt.messages` (`role: 'system'` then `content`, with other keys between),
`prompt.system_param` (`system:`), `prompt.system_instruction`, and
`prompt.responses_instructions` (`instructions:`). LangChain templates and
messages report as `prompt.langchain_template` and `prompt.langchain_message`.
Each reads a string or template literal, or an identifier resolved to one in the
same file. The body needs a role statement and an instruction cue, and must not
be interface copy.

`prompt.file` is a High `prompt_leak` for a shipped prompt file: a `.prompt` or
`.txt` file under a `public` or `src` path, at least 300 characters, with a role
statement and at least two instruction lines. Markdown is classed as
documentation in folder scans, so a `.md` file is not read there. Test, example,
locale, readme and `docs` paths are never read. The file rule does not run when
the file already has a line or shape finding.

## Debug artifacts

Each console or debugger statement is one Low finding. Their combined weight is
capped by the debug ceiling (see Scoring), so a noisy bundle does not drown out
real leaks.

## Suppression

Put a comment in the code to silence findings on its own line and the line after:

```
// sentinel:ignore <token> <reason>
```

- `<token>` is a category name (`secret`, `logic_in_client`, `sourcemap`,
  `endpoint_map`, `prompt_leak`, `debug_artifact`) or `all`.
- `<reason>` is required and must contain a letter or digit. Without a reason
  the comment silences nothing.
- Rule names are not accepted as tokens. Findings carry their category, not the
  rule that produced them.

Files and folders can be excluded from the scan with `.sentinelignore` at the
scan root. It uses gitignore syntax (comments with `#`, negation with `!`,
directory-only patterns ending in `/`, anchored patterns containing `/`). It
changes what Sentinel reads, not what git tracks.

## Dismissals

A dismissal is keyed by the finding's fingerprint, so it survives a line moving.
Three kinds:

- `false_positive` removes the finding from the report.
- `structural` keeps it in the report as structural and never scores it.
- `accepted_risk` keeps it in Exposure but not in the open exposure, until its
  expiry. A dismissal with no expiry stays in force.

`ApplyDismissals` recomputes the model from the surviving findings and keeps
their F-numbers.

## Scoring

Each scored finding gets a weight `w = G × V × C × H`:

- **G**, what a copier gains from the category: `secret` 0.60, `logic_in_client`
  0.45, `sourcemap` 0.40, `prompt_leak` 0.30, `endpoint_map` 0.15,
  `debug_artifact` 0.20. Debug findings that are desktop shell settings or
  hidden Unicode (rules `electron.`, `tauri.`, `unicode.`) use 0.40.
- **V**, the severity: Critical 1.00, High 0.75, Medium 0.45, Low 0.15.
- **C**, the confidence: `confirmed` 1.00 (a URL finding, seen in the shipped
  response), `likely` 0.80 (a named rule, or any category that is not a guess),
  `possible` 0.40 (an unnamed or entropy secret, endpoint maps, debug artifacts).
- **H**, shipping: a secret in server, tooling or test code counts 0.50, since
  it does not reach a browser. Everything else counts 1.00.

Per category, the weights combine as `B = min(ceiling, 1 − Π(1 − w))`. The
ceilings are 0.05 for `debug_artifact` and 0.15 for `endpoint_map`; other
categories have none. Then:

    Exposure = round(100 × (1 − Π(1 − B)))    over the categories
    Score    = 100 − Exposure

Classes: an `endpoint_map` finding at Low severity is structural. It is shown
and never scored. Everything else is exposure. A folder with no files read, or a
URL that failed to fetch, is unmeasured: it has no Exposure and a Score of 0.

Worked examples, from the scan of the demo folders:

- StudyForge (`demo/studyforge`): one critical named secret, one high
  `logic_in_client`, one high `prompt_leak`, one high `sourcemap`, three low
  `debug_artifact`. Exposure 77, Score 23.
- Tradequote at HEAD (`demo/tradequote`): one high `logic_in_client` and one
  medium `endpoint_map`, which is scored because it is not Low. Exposure 29,
  Score 71.

## URL scans: lazy chunks, WebAssembly, probes

A URL scan follows the scripts the page reaches, within fixed limits: 40
requests (each chunk costs its read and its `.js.map` probe), 20 MiB in total,
and 2 MiB per script. Only same-origin `.js`, `.mjs` and `.cjs` files are
followed. References are followed two levels from the page's scripts: the
first level is expanded, the second is read but not expanded. The reference
shapes read are `import("./…")` chunks, `modulepreload` links, Vite
`.f||(.f=[…])` dependency lists, webpack chunk maps, Workbox `__WB_MANIFEST`
entries, `serviceWorker.register`, and the `files`, `entrypoints` and `assets`
arrays of a JSON manifest. A reference these patterns do not match is a
coverage gap, not a clean result. Anything over a limit is listed under
coverage as skipped, and the scan is marked truncated when items remain
unread.

`/sw.js`, `/service-worker.js`, `/asset-manifest.json` and `/manifest.json` are
tried on every URL scan. A 404 or an HTML answer is silent and is never a gap.

WebAssembly modules a script names are read, up to 8 MiB each and four at most.
Only printable strings of 16 characters or more are scanned; the module is not
decoded, and coverage records that. A named secret reports under its secret
rule, or `wasm.secret`. A role line with an instruction cue reports as
`wasm.prompt`, under the same cue rules as the Prompts section.

Probes are fixed GET requests: 14 spec paths, 5 API-doc paths (including
`/api/docs`) and `/graphql`. Each spec path has a `probe.<slug>` rule, for
example `probe.env-production` or `probe.git-head`. A probe reports only when the
answer matches the shape of the file it names, so an HTML catch-all does not.
`probe.graphql` sends one anonymous `{__typename}` query. No probe sends
introspection, POST requests or credentials.

## Coverage and blind spots

Every report says what it read. `Coverage` records the rules that ran, the files
and bytes read, and the skipped groups with a reason:

- test files and server files: read for secrets only, not shipped to a browser;
- generated and vendored output: build or dependency output, not read;
- oversized and unreadable files;
- for a URL, third-party scripts and scripts beyond the scan limit.

It also records how many findings were hidden by inline suppression and by
`.sentinelignore`, whether AI triage ran, and whether the result was truncated.
The inline count is approximate when two scans run at the same time.

## Desktop shells

A folder is read as a desktop app when its root has one of these markers:

- `wails.json` (Wails): the non-test `.go` backend compiles into the app binary,
  so it is read as shipped client code.
- `src-tauri/tauri.conf.json` (Tauri): the Rust under `src-tauri/` is read as
  shipped client code.
- a `package.json` that lists `electron`: its main-process JavaScript ships, and
  is read as client code like any other script.

Electron packs an app into `app.asar`, an archive whose bytes are not encrypted.
Dragnet reads each `app.asar` under the folder tree, including inside `dist/`,
`build/` and `out/`, and runs the text rules on its `.js`, `.cjs`, `.mjs`,
`.json`, `.html`, `.htm` and `.map` entries. Findings name the archive and entry,
for example `release/app.asar!/dist/main.js`, and are never autofixable. Loose
build output under `dist/`, `build/` and `out/` is still not read.

An archive is not read when it is over 64 MiB, its index is over 16 MiB or has
more than 5000 entries, or it is malformed; the Coverage report lists it with the
reason. Inner files over 1 MiB are not read. Unpacked and linked entries have no
bytes in the archive and are counted as skipped.

Desktop rule ids:

- `electron.node-integration`, `electron.context-isolation`,
  `electron.web-security`, `electron.sandbox`, `electron.insecure-content`,
  `electron.remote-module`, `electron.webview-tag`: a `BrowserWindow` option set
  in a `.js`, `.ts`, `.jsx`, `.tsx`, `.mjs` or `.cjs` file.
- `tauri.capability-wildcard`, `tauri.shell-unscoped`, `tauri.fs-scope-wide`,
  `tauri.remote-ipc-wildcard`: capability files and `tauri.conf.json`.
- `tauri.csp-null`: `tauri.conf.json` with no Content-Security-Policy.
- `tauri.v1-all-apis`: a Tauri v1 `allowlist` with `"all": true`.
- `unicode.bidi`, `unicode.zero-width`: hidden Unicode in any text file.

A switch in this list is a configuration fact, not a proof of exploitation.
Clearing it removes the finding; the code still ships, and no scan can show an
app is safe.

