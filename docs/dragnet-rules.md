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

Severities are `critical`, `high`, `medium` and `low`. The score starts at 100
and subtracts a penalty per finding: Critical 26, High 16, Medium 8, Low 3.
`debug_artifact` findings are capped at 9 points in total, so a noisy bundle
does not drown out real leaks.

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
Server code and data files are not checked.

## Sourcemaps

A `//# sourceMappingURL=` pointer to a file is a High `sourcemap` finding. An
inline `data:` map is not reported here; the exposure check reads it and reports
what it contains.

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

## Debug artifacts

Each console or debugger statement is one Low finding. Their total penalty is
capped at 9 points.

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

Dismissing a finding removes it from the report. `ApplyDismissals` recomputes
the score from the surviving findings.
