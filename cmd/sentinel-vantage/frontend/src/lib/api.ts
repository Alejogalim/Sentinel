// The UI talks to the Go core over plain HTTP + SSE, never Wails bindings alone,
// so the same screens run in a Chromium tab at localhost:7710 (see the design
// doc: Linux WebKitGTK fallback and smooth demo recording).
//
// The core listens on :7710 and also serves this UI from there. Inside the Wails
// window the UI comes from the app's own asset handler, so requests have to use
// the absolute core origin; the core's CORS guard allows wails://wails and the
// localhost dev origins.
//
// Use 127.0.0.1, not localhost: the core binds IPv4 only, and WKWebView resolves
// localhost to ::1 first, where nothing is listening.
//
// Dev uses the absolute origin too: inside `wails dev` the window's asset server
// answers 405 to every non-GET under /api, so a relative POST never reaches Vite's proxy.

export const CORE = import.meta.env.VITE_SENTINEL_API ?? 'http://127.0.0.1:7710'

/** Shape of an app as internal/store returns it. */
export type CoreApp = {
  id: number
  name: string
  kind: 'web' | 'desktop'
  root?: string
  url?: string
  /** Written into Maze's honest files: the terms, and who to ask for permission. */
  license?: string
  contact?: string
  created: string
  /** The URL the app's gateway serves, when one is connected. */
  protectedUrl?: string
  /** Whether a gateway is in front of this app, per the core. */
  perimeter?: 'connected' | 'pending' | 'none'
}

/** One leak, per the docs/archive/WORKFLOW.md finding contract. */
export type Finding = {
  id: string
  /** The stable fingerprint: item ids are "D-" plus this, not the display id. */
  fp?: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  category:
    | 'secret'
    | 'logic_in_client'
    | 'sourcemap'
    | 'endpoint_map'
    | 'prompt_leak'
    | 'debug_artifact'
  location: { url?: string; file?: string; line?: number }
  evidence: string
  why: string
  fix: string
  autofix: boolean
  /** Rule id that produced it (secrets: the rule name); absent on older reports. */
  rule?: string
  /** exposure = closable and scored; structural = cannot be hidden, shown and never scored. */
  class?: 'exposure' | 'structural'
  /** What the scanner is sure of: confirmed (a request or exact structure proved it), likely, possible. */
  confidence?: 'confirmed' | 'likely' | 'possible'
  /** True when the user accepted the risk: still counted in Exposure, shown as accepted. */
  accepted?: boolean
}

/** What a scan read, so "nothing found" is never mistaken for "safe". */
export type Coverage = {
  rules: number
  files: number
  bytes: number
  skipped?: { what: string; why: string; count: number }[]
  truncated?: boolean
  fetchFailed?: boolean
  aiTriage?: boolean
  /** Findings silenced inline (sentinel:ignore) or through .sentinelignore in this scan. */
  suppressed?: { inline: number; ignoreFile: number }
}

export type ScanReport = {
  target: string
  kind: 'url' | 'folder'
  /** Hardening score = 100 - exposure (0 when not measured). Kept for older consumers; the screen shows exposure. */
  score: number
  /** Closable exposure, 0-100, LOWER IS BETTER. null = not measured (nothing readable): never read it as 0. */
  exposure: number | null
  /** Exposure without the findings the user accepted as risk. */
  exposureOpen: number | null
  /** Findings in the structural ledger (shown, never scored). */
  structural: number
  coverage?: Coverage
  /** 2 = exposure model; absent or 1 = the old count-based score. */
  model?: number
  findings: Finding[]
  scannedAt: string
  files: number
  bytes: number
  duration: number
  notes?: string[]
}

/** What GET /api/ai/status reports about the core's one AI client. */
export type AIStatus = {
  configured: boolean
  /** True for Ollama or any base URL on this machine: nothing leaves it. */
  local: boolean
  provider: string
  model: string
}

/**
 * Where the core gets its model from.
 * - cloud: Sentinel's own hosted models (needs a licence)
 * - byo: any OpenAI-compatible endpoint the user owns
 * - ollama: a model running on this machine
 */
export type AIProviderKind = 'cloud' | 'byo' | 'ollama'

/** One provider choice plus the knobs the UI may change. */
export type AISettings = {
  provider: AIProviderKind
  baseURL: string
  /** Text model: triage, fixes, copy. Empty means the core picks a default. */
  model: string
  /** Vision model: screenshots. Empty means no image work. */
  visionModel: string
  /** Show the redacted snippets before any cloud call. */
  consentPreview: boolean
  /** The core stores the key; the raw value is never returned. */
  hasKey: boolean
}

/** What Ollama reports about this machine. */
export type OllamaStatus = {
  detected: boolean
  models: string[]
}

/** GET /api/settings. Newer than the shell: 404 means this build has no route. */
export type Settings = {
  ai: AISettings
  ollama: OllamaStatus
}

/**
 * The PUT body. An empty or absent apiKey means "keep the stored key":
 * the screen never has the old key to send back.
 */
export type AISettingsUpdate = {
  provider: AIProviderKind
  baseURL: string
  model: string
  visionModel: string
  consentPreview: boolean
  apiKey?: string
}

/** One redacted excerpt POST /api/dragnet/consent would send to a model. */
export type ConsentChunk = {
  index: number
  line: number
  endLine: number
  text: string
}

/**
 * What POST /api/dragnet/consent returns before any body reaches a provider.
 * `local` means nothing leaves the machine, so there is nothing to approve.
 * chunksTotal is the full count when the core caps the listed chunks.
 */
export type Consent = {
  chunks: ConsentChunk[]
  redactions: number
  local: boolean
  chunksTotal: number
}

/** A patch Dragnet built for one finding, not yet written to disk. */
export type FixPreview = {
  findingId: string
  title: string
  /** The core's own fix kind (e.g. the strategy it picked). Treat as opaque. */
  kind: string
  path: string
  files: string[]
  diff: string
}

/** What POST /api/dragnet/fix/apply reports after writing the patch. */
export type ApplyResult = {
  applied: boolean
  path: string
  /** Present only when the patch was committed on a branch of its own. */
  branch?: string
  /** The branch the user was on; the review diff is `from..branch`. */
  from?: string
  /** Whether the patched tree still builds. Skipped means "not checked". */
  build?: {
    ran: boolean
    ok: boolean
    tool?: string
    output?: string
    skipped?: string
  }
}

/** One coding agent the launcher can start. `installed` means its binary is on PATH. */
export type AgentInfo = {
  id: 'claude' | 'codex' | 'opencode'
  name: string
  installed: boolean
  /** Suggested names only: the user may type any model. */
  models: string[]
}

/** GET /api/agents: the terminal the core would open, and every agent it knows. */
export type AgentsResponse = {
  terminal: { found: boolean; name: string }
  agents: AgentInfo[]
}

/**
 * The sections the launcher works through, in the order it lists them.
 * `lineup` is kept only because a core built before it left the hand-off can
 * still answer it; the launcher filters those items out.
 */
export type PendingSection =
  | 'perimeter'
  | 'dragnet'
  | 'carbon'
  | 'tripwire'
  | 'maze'
  | 'build'
  | 'lineup'

/** One thing still to do for an app, from GET /api/agent/pending. */
export type PendingItem = {
  id: string
  section: PendingSection
  title: string
  status: string
}

/**
 * What POST /api/agent/launch reports. A dry run returns no `launched` and no
 * `dir`; it returns the report `prompt` for the user to copy instead.
 */
export type AgentLaunchResult = {
  launched: boolean
  agent: AgentInfo['id']
  /** Empty or absent means the agent's own default model. */
  model?: string
  dir?: string
  terminal?: string
  prompt?: string
  /** How many items the report covers (1 for a single item). */
  count?: number
  /** The sections the session touches, in the order they appear in the report. */
  sections?: PendingSection[]
}

/** The launcher's request: exactly one of `items` (non-empty) or `analyze`. */
export type AgentLaunchOptions = {
  items?: string[]
  /** A read-only session: the agent writes the plan itself through the MCP tool. */
  analyze?: boolean
  agent: AgentInfo['id']
  model?: string
  dryRun?: boolean
}

/** One stored scan of an app, oldest first in GET /api/dragnet/history. `score` is hardening (100 - exposure); `model` 1 rows have no exposure. */
export type ScanPoint = {
  scannedAt: string
  score: number
  findings: number
  critical: number
  high: number
  medium: number
  low: number
  model?: number
  exposure?: number | null
  structural?: number
  rules?: number
  files?: number
}

/** What POST /api/dragnet/fix/plan returns: the automatic fixes apply-all would try, in order. Read-only. */
export type FixPlan = {
  fixes: { findingId: string; title: string; kind: string; path: string; files: string[] }[]
  /** The folder's git state, as the core found it. */
  git: { repo: boolean; branch?: string; detached?: boolean; hasCommits?: boolean }
  /** "branch" commits the fixes on a new branch; "in_place" edits the files directly. */
  mode: 'branch' | 'in_place'
  /** Why a branch cannot be used; present only when mode is in_place. */
  modeReason?: string
  /** Fixes whose files have uncommitted changes. In branch mode they are skipped. */
  blocked: { findingId: string; title: string; path: string; reason: string }[]
}

/** What POST /api/dragnet/fix/apply-all reports: every automatic fix applied in one go, then a fresh scan. */
export type ApplyAllResult = {
  applied: { findingId: string; title: string; path: string }[]
  /** Fixes that were not applied, each with the core's reason. */
  skipped: { findingId: string; title: string; path: string; reason: string }[]
  /** Findings left after the rescan. */
  remaining: number
  mode: 'branch' | 'in_place'
  /** Why the run fell back to in place; present only then. */
  modeReason?: string
  /** Present only when the fixes were committed on a branch of their own. */
  branch?: string
  from?: string
  /** Hardening score after the rescan. */
  score: number
}

/** What POST /api/dragnet/dismiss reports. */
export type DismissResult = {
  fingerprint: string
  score: number
  exposure?: number | null
  /** Total dismissals for this app, not just this one. */
  dismissed: number
}

/** false_positive leaves the report; structural moves to the structural ledger; accepted_risk stays counted but marked accepted. */
export type DismissKind = 'false_positive' | 'structural' | 'accepted_risk'

/** One dismissed finding, newest first. A restore brings it back on the next scan. */
export type DismissedFinding = {
  fingerprint: string
  category: Finding['category']
  file?: string
  url?: string
  line?: number
  evidence: string
  reason?: string
  /** 'agent' when a coding agent dismissed it through the MCP tool; absent means 'user'. */
  source?: 'user' | 'agent'
  /** Absent means false_positive (older rows). */
  kind?: DismissKind
  /** accepted_risk expires; after this the finding is open again. */
  expires?: string
  created: string
}

/** What POST /api/dragnet/restore reports. */
export type RestoreResult = { restored: boolean; dismissed: number }

/** One secret the app ever scanned that has no rotation attestation yet. */
export type PendingRotation = {
  fingerprint: string
  file: string
  rule: string
  /** Redacted by the core, e.g. "sk-p...redacted". */
  evidence: string
  /** RFC3339 once the secret has left the report; empty while it is still in the code. */
  fixedAt: string
}

/** What GET /api/dragnet/rotations reports. Attested secrets are not listed. */
export type RotationsResult = { pending: PendingRotation[] }

/** What internal/protect.Detect reports about an app's stack. */
export type FortifyProfile = {
  framework: 'vite' | 'next' | 'cra' | 'astro' | 'sveltekit' | 'static' | 'go' | 'node' | 'unknown'
  /** "" for a web app, else the desktop shell that wraps it. */
  desktop: '' | 'electron' | 'tauri' | 'wails'
  /** Root-relative public dir served at "/", "" when none; "." is the repo root. */
  webRoot: string
  server: 'go-mux' | 'express' | ''
  /** Root-relative file holding the mux or the express app; "" when none. */
  serverFile: string
  deploy: 'vercel' | 'netlify' | 'fly' | 'docker' | ''
  notes: string[]
}

/**
 * missing = Sentinel can write it · applied = in place · partial = part of it is ·
 * present = the user's own file, left alone · not_applicable = no reason to ·
 * agent_only = no generator for this stack, a coding agent can do it.
 */
export type ProtectionStatus =
  | 'missing'
  | 'applied'
  | 'partial'
  | 'present'
  | 'not_applicable'
  | 'agent_only'

/** One protection the plan offers. Not a finding: never scored, never in the report. */
export type ProtectionItem = {
  /** "T-canaries" | "M-honest" | "M-trap". */
  id: string
  title: string
  /** One plain sentence: why this is worth doing. */
  why: string
  status: ProtectionStatus
  /** The reason for the status, or what is left to do. */
  detail: string
  /** Files the patch writes, root-relative. */
  files: string[]
  /** True when Sentinel can write it itself. */
  autofix: boolean
}

/** The app's trap content: the prefix, and whether signed content is shipped. */
export type FortifyTrap = {
  prefix: string
  published: boolean
  decoys: number
  /** The date in trap.json; "" before the first publish. */
  rotation: string
  /** .sentinel/ is git-ignored (false when the folder is not a git repo). */
  ignored: boolean
}

/** The knobs behind the honest files. Empty strings fall back to the core's defaults. */
export type FortifySettings = {
  canonicalUrl: string
  contact: string
  license: string
  /** Stable, generated once by the core; the trap's URL stem. */
  trapPrefix: string
}

/** What GET /api/fortify/plan answers: the profile, the three items, the trap, the settings. */
export type FortifyPlan = {
  profile: FortifyProfile
  items: ProtectionItem[]
  trap: FortifyTrap
  settings: FortifySettings
}

/** What POST /api/fortify/preview answers: the patch, its hash, and the trap's decoys. */
export type FortifyPreview = {
  id: string
  diff: string
  files: string[]
  /** Sent back with an apply so a patch built from a stale tree is refused. */
  hash: string
  /** Present for M-trap: the decoy routes the content serves. */
  decoys?: MazeDecoy[]
}

/** What POST /api/fortify/apply reports: what was written, what was skipped, and the new plan. */
export type FortifyApplyResult = {
  applied: { id: string; title: string; files: string[] }[]
  skipped: { id: string; reason: string }[]
  /** Present only when the patches were committed on a branch of their own. */
  branch?: string
  /** The branch the user was on; the review diff is `from..branch`. */
  from?: string
  plan: FortifyPlan
}

/** What POST /api/fortify/trap/publish reports once the signed content is on disk. */
export type TrapPublish = {
  /** Root-relative path of trap.json. */
  path: string
  decoys: MazeDecoy[]
  rotation: string
  /** The linter's verdict; a 422 carries the same list. */
  problems: MazeProblem[]
}

/** One snapshot in the Witness timeline. Halves are recorded, not implied. */
export type WitnessView = {
  id: number
  digest: string
  /** Stable fingerprint of the files only; the history groups by this. */
  contentDigest: string
  created: string
  subjectName: string
  kind: 'folder' | 'url'
  fileCount: number
  /** A timestamp token is present. Press Check to verify it. */
  tsa: boolean
  /** A transparency-log entry is present. Press Check to verify it. */
  rekor: boolean
  /** The authority that signed, and its own attested time. */
  tsaUrl?: string
  tsaGenTime?: string
  tsaAnchor?: string
  /** What the snapshot left out (caps, unreadable paths). */
  notes?: string[]
  /** Canaries the bundle names but did not find in the files. */
  canariesMissing?: string[]
  /** Where each mark was found, for the detail view. */
  canaryChecks?: { value: string; file?: string; line?: number; found: boolean }[]
  /** True for a pre-v2 bundle whose date is not covered by the digest. */
  legacy?: boolean
  /** "sha256-v2" or empty for a pre-v2 bundle. */
  digestAlg?: string
  /** The public-log entry, for the detail view. */
  rekorUuid?: string
  rekorIndex?: number
  /** Why a half is missing, when the snapshot could say. */
  warnings?: string[]
}

/** What POST /api/witness/verify reports about one bundle. */
export type VerifyResult = {
  ok: boolean
  /** The bundle's own claims still hash to its digest. */
  digest: boolean
  tsa: boolean
  rekor: boolean
  problems?: string[]
  /** The token's own time, not the editable bundle field. */
  attestedTime?: string
  /** Only meaningful when subjectChecked is true. */
  matchesCurrent: boolean
  subjectChecked: boolean
  subjectError?: string
  /** Files whose hash no longer matches, named so the user knows what moved. */
  changed?: string[]
}

/** One client the suspect's marks point back to, per the evidence manifest. */
export type EvidenceSession = {
  session: string
  evidence: string[]
  firstSeen?: string
  ip?: string
  ua?: string
  requests?: number
  level?: number
  risk?: number
  signals?: string[]
  fromStore: boolean
}

/** How an evidence pack verifies. Each half is reported, never implied. */
export type EvidenceVerify = {
  ok: boolean
  items: boolean
  chain: boolean
  sig: boolean
  /** The embedded witness bundle checked out and is older than the pack. */
  witness: boolean
  version: number
  app?: string
  created?: string
  sessions: number
  problems?: string[]
}

/** pack.json as POST /api/witness/evidence returns it. */
export type EvidenceManifest = {
  v: number
  created: string
  app: { id: number; name: string; kind?: string; url?: string; root?: string }
  suspect: { root?: string; url?: string; text?: boolean }
  canaries: string[]
  decoded: { hits: unknown[]; sessions: unknown[]; candidates?: unknown[] }
  sessions: EvidenceSession[]
  chain: { lines: number; chained: number; legacy: number; ok: boolean; problems?: string[] }
  witness?: {
    digest: string
    created: string
    attestedTime?: string
    tsa: boolean
    rekor: boolean
    canariesMissing?: string[]
    notes?: number
  }
  items: { name: string; kind: string; sha256: string }[]
  digest: string
  warnings?: string[]
  limitations: string[]
  summary: string
}

/** A stored pack, as the list route reports it. */
export type EvidenceSummary = {
  id: string
  file: string
  app: string
  appId: number
  created: string
  sessions: number
  hits: number
  chainOk: boolean
  signed: boolean
}

/** What POST /api/witness/evidence returns. */
export type EvidenceCreated = {
  id: string
  manifest: EvidenceManifest
  verify: EvidenceVerify
  warnings?: string[]
}

/** The full <app>.witness.json as GET /api/witness/bundle returns it. */
export type WitnessBundle = {
  v: number
  subject: {
    kind: 'folder' | 'url'
    name: string
    files: { path: string; sha256: string }[]
    screenshots?: { name: string; sha256: string }[]
  }
  digestAlg?: string
  canaries: string[]
  canaryChecks?: { value: string; file?: string; line?: number; found: boolean }[]
  notes?: string[]
  created: string
  digest: string
  tsa?: { url: string; token: string; genTime?: string; anchor?: string }
  rekor?: {
    uuid: string
    logIndex: number
    logID?: string
    integratedTime?: number
    body?: string
    publicKey?: string
    inclusionProof?: unknown
  }
}

/** One fake thing only a flagged session may find. The canary marks what it copies. */
export type MazeDecoy = {
  route: string
  kind: 'endpoint' | 'page' | 'row'
  body: string
  canary: string
}

/** maze.bundle.json, signed on approval. Files are plain text, named by filename. */
export type MazeBundle = {
  v: number
  app: string
  rotation: string
  files: Record<string, string>
  decoys: MazeDecoy[]
  /** Empty until the core signs this bundle. */
  signature: string
}

/** One linter finding. "block" must stop approval; "warn" is worth seeing. */
export type MazeProblem = {
  field: string
  rule: string
  detail: string
  /** The offending text or value, shown only behind the technical-details disclosure. */
  raw?: string
  severity: 'block' | 'warn'
}

/** What POST /api/maze/draft returns: the draft plus the linter's verdict. */
export type MazeDraft = {
  bundle: MazeBundle
  problems: MazeProblem[]
}

/** What POST /api/maze/approve returns once the core has signed the bundle. */
export type MazeApproval = {
  bundle: MazeBundle
  problems: MazeProblem[]
  approved: boolean
}

/** One tracked file that names a trap route or a canary. */
export type MazeLeak = { file: string; line: number; what: string }

/** What GET /api/maze/status answers: one app's published content, gateway and results. */
export type MazeStatus = {
  perimeter: {
    connected: boolean
    publicUrl?: string
    /** When the bundle Perimeter is serving now was signed. */
    servingSignedAt?: string
    /** True when the gateway is serving the newest bundle Sentinel signed. */
    match: boolean
  }
  /** Null before the first publish. */
  published: {
    signedAt: string
    ageDays: number
    honest: number
    traps: number
  } | null
  repo: {
    /** False when the app has no source folder to read. */
    checked: boolean
    /** False when only part of the repo could be read; missing on cores before the field. */
    complete?: boolean
    /** Why the check was partial, in a sentence written for the person. */
    reason?: string
    leaks: MazeLeak[]
    sentinelIgnored: boolean
  }
  served: { path: string; status: number; ok: boolean }[]
  results: {
    honestReads: number
    trapsServed: number
    flaggedSessions: number
    /** When the counts started. */
    since: string
  }
}

/** Every kind Tripwire generates. Older cores only send the four code kinds. */
export type CanaryKind =
  | 'record'
  | 'copy'
  | 'seed'
  | 'route'
  | 'response_field'
  | 'css'
  | 'meta'
  | 'storage'
  | 'error'
  | 'config'
  | 'function'
  | 'field'
  | 'endpoint'
  | 'sku'

/** How far a mark got, from the last check. Never read as "safe". */
export type CanaryStatus = 'new' | 'in_source' | 'shipped' | 'live' | 'missing'

/**
 * One mark generated in the app's own naming style. `placement` is the spot it
 * belongs in; `status` is what the last check found, not a promise.
 */
export type Canary = {
  value: string
  kind: CanaryKind | string
  /** The file or route the patch puts it in. */
  where: string
  created: string
  /** A sentence naming the file and the spot, e.g. "src/screens/Stats.tsx — the empty state". */
  placement?: string
  /** "ai" when the model wrote it from the app, "template" when Sentinel did. */
  origin?: 'ai' | 'template' | string
  status?: CanaryStatus | string
  /** When the status was last measured; absent when never checked. */
  checked?: string
  /**
   * A `record` mark's whole catalogue row, as compact JSON: the object the app's
   * data file gets. Absent for every other kind.
   */
  body?: string
}

/** What POST /api/tripwire/generate answers: the set, how it was made, and why not AI. */
export type TripwireGenerate = {
  canaries: Canary[]
  origin: 'ai' | 'template'
  /** How many marks the model wrote; absent on a core that predates the count. */
  aiCount?: number
  /** How many marks the set holds; absent on a core that predates the count. */
  total?: number
  /** Set when the model could not be used; the marks are the template set. */
  aiError?: string
}

/** One mark's verdict from POST /api/tripwire/check. */
export type MarkCheck = {
  value: string
  kind: string
  status: CanaryStatus | string
  /** file:line in the source, or the built/shared file or URL it shipped in. */
  where: string
}

/** What POST /api/tripwire/check measured. `shipped` of `total` is the honest count. */
export type TripwireCheck = {
  /** "build" | "live" | "source": how far the check could go. */
  mode: string
  ran: boolean
  /** Why the build or the fetch did not run; empty when it did. */
  reason: string
  command: string
  marks: MarkCheck[]
  shipped: number
  total: number
}

/** A canary found in decoded text, and the mark that travelled with it. */
export type TripwireHit = {
  canary: string
  kind: string
  /** The per-session suffix on a decoy row, absent for plain source canaries. */
  mark?: string
  /** file:line for source hits, "input" for pasted text. */
  where: string
}

/** A session the ledger ties to what was decoded. */
export type TripwireSession = {
  session: string
  /** "mark BM-7741-Q-K3PZ7QXR", "key order of {..} records". */
  evidence: string[]
}

/** What POST /api/tripwire/decode returns: canaries found plus the sessions behind them. */
export type Decoded = {
  hits: TripwireHit[]
  sessions: TripwireSession[]
  /** Sessions the watermark only suggests: an ambiguous mark or key order. */
  candidates?: TripwireSession[]
  /** Files a folder walk skipped as too large to decode. */
  skipped?: string[]
}

/** The source patch that plants the canaries, before it is written. */
export type TripwirePatch = {
  diff: string
  files: string[]
  /** SHA-256 of diff; apply sends it back and the core refuses another patch. */
  hash?: string
}

/** What POST /api/tripwire/patch/apply reports after writing the patch. */
export type TripwireApply = {
  applied: boolean
  path?: string
  /** Present only when the patch was committed on a branch of its own. */
  branch?: string
  /** The branch the user was on; the review diff is `from..branch`. */
  from?: string
  /** Whether the patched tree still builds. Skipped means "not checked". */
  build?: {
    ran: boolean
    ok: boolean
    tool?: string
    output?: string
    skipped?: string
  }
}

/**
 * The suspect side of a comparison: a live URL, a local folder, or a public
 * repository (cloned shallow into a temp dir). The core records whichever one
 * was given; no address means decode-only, with no screens compared.
 */
export type LineupSuspect = {
  url?: string
  root?: string
  repo?: string
  commit?: string
  path?: string
}

/**
 * How strongly the evidence points at copying. This replaces the old
 * `verdict.copied` headline: proof is a strong mark or an asserted session,
 * strong is repeated likeness, and below that the screen never says "copied".
 */
export type LineupStrength = 'proof' | 'strong' | 'support' | 'not_enough' | 'not_looked_for'

/** One recorded step, captured on both apps and compared by pHash. */
export type LineupStep = {
  name: string
  /** Screenshot file name under the report's directory, empty if none was taken. */
  originalShot: string
  suspectShot: string
  /** pHash Hamming distance: 0 is identical, higher is less alike. */
  phashDistance: number
  /**
   * How the step was captured: "ok", "missing_control" (the step's control was
   * not on the page) or "capture_error" (a timeout or a page that would not
   * load). An empty string is an older report and reads as "ok".
   */
  status?: 'ok' | 'missing_control' | 'capture_error' | ''
  /** Why the capture failed, when it did. */
  error?: string
  /** When the suspect was captured for this step. */
  at?: string
  /** The suspect's answer for this step, when it was a live page. */
  httpStatus?: number
  /** SHA-256 of the suspect's body bytes, when there were any. */
  bodySHA256?: string
  /** Both screenshots exist and the distance is real: the core's one rule. */
  comparable?: boolean
}

/** The Perimeter client behind a matched session, when the ledger line names one. */
export type LineupSessionClient = {
  id: string
  ipHash?: string
  uaLabel?: string
  firstSeen?: string
  records?: number
}

/** A session the ledger tied to a Tripwire hit, with when it was first seen. */
export type LineupSession = TripwireSession & {
  firstSeen?: string
  client?: LineupSessionClient
}

/** One mark hit: where it was found, whether it is strong, and the bytes around it. */
export type LineupMarkHit = TripwireHit & {
  /** The session the mark was served to, when the ledger says. */
  session?: string
  firstSeen?: string
  /** The mark's kind in Tripwire (record, served id, data-row-id, canary…). */
  kind?: string
  /** A weak hit alone never lifts the strength above `support`. */
  strong?: boolean
  /** Up to 200 characters around the match. */
  excerpt?: string
  /** SHA-256 of the file or body the mark was found in. */
  sha256?: string
}

/** What Tripwire decoded from the suspect's pages, responses and files. */
export type LineupTripwire = {
  hits: LineupMarkHit[]
  sessions: LineupSession[]
  /** Ambiguous sessions: an ambiguous mark or key order. */
  candidates?: LineupSession[]
  /** Files the folder walk did not decode: too large or unreadable. */
  skipped?: string[]
  /** Files and body bytes the decoder actually read: captured bodies, page text, folder files. */
  scannedFiles?: number
  scannedBytes?: number
}

/** One Perimeter ledger the run read, and the shape of its first and last lines. */
export type LineupLedgerRef = { path: string; lines: number; head: string; tail: string }

/** How many marks were searched, and how many can prove copying on their own. */
export type LineupSearched = {
  marks: number
  strong: number
  ledgers?: LineupLedgerRef[]
}

/** What a run looked at, and what it could not. */
export type LineupCoverage = {
  fetched: string[]
  skipped: string[]
  truncated: string[]
  blockedOrigins: string[]
  notes: string[]
}

/** The run's inputs, so a report is reproducible. */
export type LineupInputs = {
  originalUrl?: string
  browser?: string
  startedAt?: string
  finishedAt?: string
}

/** How protectable a copied feature is: expression is copyrightable, function is not. */
export type LineupProtectability = 'expression' | 'mixed' | 'function'

/** One area of one step the vision judge compared, with the evidence it cited. */
export type LineupClaim = {
  /** The flow step the claim is about, named exactly as the run captured it. */
  step: string
  /** One of the fixed areas: navigation, header, data table, form, summary, colour & type, copy, layout, icons. */
  area: string
  /** A short label the model chose; not a matching key. */
  feature: string
  evidence_nodes: string[]
  evidence_regions: string[]
  protectability: LineupProtectability
  similarity: number
  rationale: string
}

/** Stage 2 runs twice with the order swapped; dropped claims cited no evidence. */
export type LineupStage2 = {
  model: string
  runs: number
  claims: LineupClaim[]
  dropped: number
  /** Present when the judge failed; the stage-1 report is still usable. */
  error?: string
}

export type LineupVerdict = {
  similarity: number
  copied: boolean
  /** True when too little was captured or a step failed: similarity is not evidence of copying. */
  inconclusive?: boolean
  summary: string
  /** The headline: proof, strong, support, not_enough or not_looked_for. */
  strength?: LineupStrength
  /** At most four plain sentences, strongest first. */
  why?: string[]
  /** What would raise the strength, in the core's words. */
  next?: string[]
  /** The three numbers the strength is built from, 0..1. */
  parts?: { pixel?: number; structure?: number; named?: number }
}

/** The Witness bundle that matches this comparison, when one exists. */
export type LineupWitnessRef = {
  id: number
  created: string
  digest: string
}

/** The full comparison, as POST /api/lineup/run and GET /api/lineup/report return it. */
export type LineupReport = {
  id: number
  appId: number
  /** The original app's name. */
  app: string
  suspect: LineupSuspect
  created: string
  /** 2 for this report shape; absent on reports stored by an older build. */
  v?: number
  /** A report stored before v2: strength comes from its stored hits only. */
  legacy?: boolean
  steps: LineupStep[]
  /** Accessibility-tree shingle overlap, 0..1. */
  a11yJaccard: number
  tripwire: LineupTripwire
  stage2: LineupStage2 | null
  verdict: LineupVerdict
  witness: LineupWitnessRef | null
  /** How many marks were searched, and how many of them are strong. */
  searched?: LineupSearched
  /** What was and was not looked at. */
  coverage?: LineupCoverage
  /** The original's address and the run's window. */
  inputs?: LineupInputs
}

/** One row of GET /api/lineup/reports: enough to pick a report, no screenshots. */
export type LineupSummary = {
  id: number
  appId: number
  suspect: LineupSuspect
  created: string
  similarity: number
  hits: number
  caseId?: number
  strength?: LineupStrength
  /** The first sentence of the verdict's `why`, for a one-line row. */
  why?: string
  /** The Witness bundle this report cites, when it had one. */
  witnessId?: number
}

/* ---------------------------------------------------------------------------
 * Lineup cases: one suspect, its comparisons, notices and notes.
 * Shapes mirror the contract's §3 routes.
 * ------------------------------------------------------------------------ */

export type LineupCaseStatus = 'open' | 'notice_ready' | 'notice_sent' | 'resolved' | 'dismissed'

/** Where a case came from: the user, Nightscope, a Perimeter session, or their agent. */
export type LineupCaseSource = 'manual' | 'nightscope' | 'perimeter' | 'agent'

/** The newest comparison under a case, reduced to what a list row shows. */
export type LineupReportSummary = {
  id: number
  created: string
  strength?: LineupStrength
  why?: string
  hits?: number
  witnessId?: number
}

/** One row of GET /api/lineup/cases. */
export type LineupCase = {
  id: number
  appId?: number
  title?: string
  suspect: LineupSuspect
  source: LineupCaseSource
  sourceRef?: string
  status: LineupCaseStatus
  strength?: LineupStrength
  host?: string
  created?: string
  updated?: string
  lastReport?: LineupReportSummary
  reports?: number
  notices?: number
}

/** One drafted notice, stored with the case. */
export type LineupNotice = {
  id: number
  caseId: number
  reportId: number
  channel: string
  recipient?: string
  subject: string
  body: string
  created: string
  sentAt?: string
}

/** One note, from the user, their agent, or Sentinel itself. */
export type LineupCaseNote = {
  id: number
  caseId: number
  at: string
  author: 'you' | 'agent' | 'sentinel'
  text: string
}

/** GET /api/lineup/cases/{id}: the case with everything filed under it. */
export type LineupCaseDetail = LineupCase & {
  appId?: number
  reports: LineupReportSummary[]
  notices: LineupNotice[]
  notes: LineupCaseNote[]
  /** The family preview the core computes for this case's app. */
  marksSearched?: { marks: number; strong: number; apps: string[] }
}

/** GET /api/lineup/marks: what the form will search for, before running. */
export type LineupMarksPreview = {
  marks: number
  strong: number
  apps: { id: number; name: string; count: number }[]
}

/** GET /api/lineup/host: who serves the suspect, and how the core knows. */
export type LineupHost = {
  provider: string
  evidence: string[]
  abuseContact?: string
  form?: string
}

/** One required field of a notice channel. */
export type LineupChannelField = { key: string; label: string; required: boolean }

/** One takedown channel: where it goes and what it needs. */
export type LineupChannel = {
  id: string
  name: string
  /** An address or a form URL. */
  where: string
  fields: LineupChannelField[]
  notes?: string
}

/** A compiled notice, before the user edits or sends it. */
export type LineupDraft = {
  channel: string
  recipient?: string
  subject: string
  body: string
  attachments?: string[]
}

/** A required field that is empty. The core names it; the UI links to Settings. */
export type LineupMissing = string | { key?: string; label?: string }

/** POST /api/lineup/notice answers a draft plus what it still needs. */
export type LineupNoticeResult = {
  /** The stored draft's id, so the dialog can mark it sent. */
  id?: number
  draft: LineupDraft
  missing?: LineupMissing[]
}

/** The notice profile: who is complaining, in the words a takedown needs. */
export type LineupProfile = {
  name: string
  email: string
  address: string
  phone: string
  company: string
  signature: string
}

export type LineupProfileUpdate = Partial<LineupProfile>

/**
 * One Nightscope hit: a Tripwire mark found in public code (`canary`) or an
 * app-store listing that resembles the app (`lookalike`). A canary hit is the
 * one worth acting on, and the only one the UI tints.
 */
export type NightscopeHit = {
  id: number
  appId: number
  source: 'github' | 'github-repos' | 'itunes' | 'web'
  kind: 'canary' | 'lookalike'
  canary?: string
  url: string
  title?: string
  repo?: string
  path?: string
  snippet?: string
  score?: number
  firstSeen: string
  lastSeen: string
}

/** One source's outcome for a run: why a disabled source cannot search. */
export type NightscopeSourceStatus = {
  name: string
  enabled: boolean
  reason?: string
  hits: number
  error?: string
}

/** What one sweep did; POST /api/nightscope/run and the CLI both return it. */
export type NightscopeRunResult = {
  runId: number
  appId: number
  app: string
  started: string
  finished: string
  status: 'ok' | 'partial' | 'error' | 'skipped'
  error?: string
  newHits: number
  totalHits: number
  hits: NightscopeHit[]
  sources: NightscopeSourceStatus[]
  notified: boolean
  notifyError?: string
}

/** One stored run, as GET /api/nightscope/runs returns it. */
export type NightscopeRun = {
  id: number
  appId: number
  started: string
  finished: string
  status: 'ok' | 'partial' | 'error' | 'skipped'
  error?: string
  newHits: number
  totalHits: number
  sources: NightscopeSourceStatus[]
  notifyError?: string
}

/** GET /api/nightscope/status: what Nucleus would search, and each app's last run. */
export type NightscopeStatus = {
  sources: NightscopeSourceStatus[]
  apps: { appId: number; app: string; lastRun?: NightscopeRun; due: boolean }[]
  intervalHours: number
}

/**
 * The settings view. The webhook URL is a credential, so the core answers
 * whether one is set and the host it points at, never the URL.
 */
export type NightscopeSettings = {
  webhookHost: string
  hasWebhook: boolean
  ignoreRepos: string[]
  /** Repos whose forks the GitHub-repositories source scans too. */
  watchRepos: string[]
  /** The app's own store listings (track ids or seller names). */
  ownListings: string[]
  sources: string[]
  intervalHours: number
  /** A source token is stored or present in the environment; the value never comes back. */
  hasGitHubToken: boolean
  hasBraveKey: boolean
  /** True when the credential came from the process environment, not the file. */
  githubTokenFromEnv: boolean
  braveKeyFromEnv: boolean
  /** A live trial or a licence lets a sweep run. */
  entitled: boolean
  trialActive: boolean
  /** The trial has never been started and no licence is active. */
  trialAvailable: boolean
  trialEndsAt?: string
  trialDays: number
  trialDaysLeft: number
}

/**
 * The PUT body. An empty or absent webhookURL keeps the stored one (the screen
 * never receives it); clearWebhook removes it.
 */
export type NightscopeSettingsUpdate = {
  webhookURL?: string
  clearWebhook?: boolean
  ignoreRepos?: string[]
  watchRepos?: string[]
  ownListings?: string[]
  sources?: string[]
  intervalHours?: number
  /** Write-only: the value is stored locally and never returned. */
  githubToken?: string
  clearGitHubToken?: boolean
  braveKey?: string
  clearBraveKey?: boolean
}

/**
 * What POST /api/nightscope/open-in-lineup returns: where Lineup should look,
 * and the case the core created or found for this hit (source "nightscope").
 */
export type NightscopeSuspect = {
  suspect: LineupSuspect
  caseId?: number
}

/* ---------------------------------------------------------------------------
 * Carbon v2: scan the selected app, harden it with the user's agent, verify.
 *
 * Shapes mirror internal/carbon/v2.go exactly. Every number is measured on a
 * throwaway copy of the app; the screen never invents one.
 * ------------------------------------------------------------------------ */

export type CarbonJobKind = 'scan' | 'measure' | 'verify'
export type CarbonJobState = 'running' | 'done' | 'error'

/** One real step the core reported. `step` is stable: detect, read, plan, build, measure, tests, smoke. */
export type CarbonJobStep = {
  step: string
  detail: string
  at: string
}

/** One long run per app. Poll GET /api/carbon/job every second while `running`. */
export type CarbonJob = {
  appId: number
  kind: CarbonJobKind
  state: CarbonJobState
  steps: CarbonJobStep[]
  started: string
  finished?: string
  error?: string
}

export type CarbonEvidence = {
  file: string
  line?: number
  note: string
}

export type CarbonItemStatus = 'planned' | 'verified' | 'broke_app' | 'skipped' | 'still_open'

/** One tailored plan entry, straight from the catalog with this project's evidence. */
export type CarbonItem = {
  id: string
  title: string
  why: string
  protects: string
  strength: 'high' | 'medium' | 'low'
  risk: 'high' | 'medium' | 'low'
  riskNote: string
  evidence: CarbonEvidence[]
  files: string[]
  steps: string[]
  verify: string[]
  status: CarbonItemStatus
  detail?: string
}

export type CarbonRejected = {
  id: string
  title: string
  reason: string
}

export type CarbonCrownJewel = {
  file: string
  line: number
  name: string
  why: string
  client: boolean
}

/**
 * The stack the core detected (internal/protect.Profile + the carbon tags).
 * The screen renders it as human labels via `detectedParts`: framework, server
 * and desktop, never the raw stack and language tags joined together.
 */
export type CarbonProfile = {
  framework?: string
  desktop?: string
  webRoot?: string
  server?: string
  deploy?: string
  stacks?: string[]
  languages?: string[]
}

export type CarbonPlan = {
  appId: number
  /** git HEAD at scan time; the baseline Verify compares against. */
  commit?: string
  profile: CarbonProfile
  crownJewels: CarbonCrownJewel[]
  items: CarbonItem[]
  rejected: CarbonRejected[]
  /** Every file whose content was sent to the model. */
  read: string[]
  sentBytes: number
  /** ai = the cloud model; agent = the user's own coding agent; template = the checklist. */
  origin: 'ai' | 'agent' | 'template'
  model?: string
  /** Which agent wrote it when origin is "agent": claude | codex | opencode. */
  agent?: string
  /** One plain sentence a user reads; never a raw provider error. */
  aiError?: string
  /** The raw technical cause, shown only inside a disclosure. */
  aiDetail?: string
  summary: string
  created: string
}

export type CarbonLeak = {
  kind: 'sourcemap' | 'secret' | 'debug'
  /** Path inside the build output. */
  file: string
  detail: string
}

export type CarbonComponents = { logic: number; names: number; text: number }

/** Raw values behind the percentages, so an n is always next to its number. */
export type CarbonCounts = {
  logicTotal: number
  logicShipped: number
  namesTotal: number
  namesFound: number
  textTotal: number
  textFound: number
}

export type CarbonBuildInfo = {
  ran: boolean
  command: string
  seconds: number
  bytes: number
  files: number
  /** Why the build did not run, when it did not. */
  reason?: string
}

export type CarbonBand = 'low' | 'moderate' | 'high' | 'very_high'

/** One measurement of what ships. Exposure -1 means the build did not run. */
export type CarbonMeasurement = {
  id: number
  appId: number
  commit?: string
  dirty: boolean
  built: CarbonBuildInfo
  exposure: number
  band: CarbonBand | ''
  components: CarbonComponents
  counts: CarbonCounts
  leaks: CarbonLeak[]
  created: string
}

export type CarbonGateName = 'build' | 'tests' | 'smoke' | 'package'
export type CarbonGateStatus = 'pass' | 'fail' | 'skipped' | 'not_checked'

/** One verification check. `detail` is a plain sentence; `errors` is capped by the core. */
export type CarbonGate = {
  name: CarbonGateName | string
  status: CarbonGateStatus | string
  detail: string
  command?: string
  seconds: number
  passed?: number
  total?: number
  errors?: string[]
}

export type CarbonVerdict = 'closed' | 'still_open' | 'broke_app' | 'cannot_verify'

export type CarbonItemVerdict = {
  id: string
  verdict: CarbonVerdict | string
  detail: string
}

/** What GET /api/carbon/verify returns after a verification run. */
export type CarbonVerifyResult = {
  appId: number
  base: string
  head: string
  gates: CarbonGate[]
  items: CarbonItemVerdict[]
  ok: boolean
  /** The hardened side's measurement, when its build ran. */
  measurement?: CarbonMeasurement
  created: string
}

/**
 * What GET /api/license reports. A licence is a signed token, checked with a
 * key embedded in the build: `active` is an offline answer, not a round trip to
 * Nucleus. The core names which gated features are open; the UI never infers it.
 */
export type LicenseStatus = {
  plan: 'free' | 'overclock' | 'student'
  email?: string
  expires?: string
  active: boolean
  unlocked: string[]
  locked: string[]
}

/** The three capability keys a licence gates, in the order the screen lists them. */
export const gatedFeatureKeys = [
  'hosted_perimeter',
  'nightscope',
  'cloud_ai',
] as const

export type GatedFeatureKey = (typeof gatedFeatureKeys)[number]

const planNames: Record<LicenseStatus['plan'], string> = {
  free: 'Free',
  overclock: 'Overclock',
  student: 'Student',
}

/** "overclock" -> "Overclock"; an unreadable plan is named Free, never invented. */
export function planName(plan: LicenseStatus['plan']): string {
  return planNames[plan] ?? 'Free'
}

/**
 * The core's answer, made safe. A missing or misspelled list means locked,
 * never "everything on": the screen may only call a feature unlocked when the
 * core named it. An old or unreadable plan reads as Free, not as paid.
 */
export function normaliseLicense(input: unknown): LicenseStatus {
  const raw = (input && typeof input === 'object' ? input : {}) as Partial<LicenseStatus>
  const plan: LicenseStatus['plan'] =
    raw.plan === 'overclock' || raw.plan === 'student' ? raw.plan : 'free'
  const list = (value: unknown): string[] =>
    Array.isArray(value) ? value.filter((key): key is string => typeof key === 'string') : []
  return {
    plan,
    email: typeof raw.email === 'string' && raw.email.trim() ? raw.email.trim() : undefined,
    expires: typeof raw.expires === 'string' && raw.expires.trim() ? raw.expires.trim() : undefined,
    active: raw.active === true,
    unlocked: list(raw.unlocked),
    locked: list(raw.locked),
  }
}

/** A stored licence that no longer verifies reads as expired, not as free. */
export function licenseExpired(license: LicenseStatus): boolean {
  return !license.active && (license.plan === 'overclock' || license.plan === 'student')
}

/** Only an explicit unlock counts; a key the core did not name stays locked. */
export function licenseUnlocked(license: LicenseStatus, key: GatedFeatureKey): boolean {
  return license.active && license.unlocked.includes(key)
}

function text(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

function aiProvider(value: unknown): AIProviderKind {
  return value === 'byo' || value === 'ollama' || value === 'cloud' ? value : 'cloud'
}

/**
 * The core's answer, made safe. A partial body does not crash the screen:
 * unknown providers read as Sentinel Cloud, a missing consent flag reads on
 * (the privacy-safe default), and hasKey is only true when the core says so.
 */
export function normaliseSettings(input: unknown): Settings {
  const raw = (input && typeof input === 'object' ? input : {}) as Record<string, unknown>
  const rawAI = (raw.ai && typeof raw.ai === 'object' ? raw.ai : {}) as Record<string, unknown>
  const rawOllama = (
    raw.ollama && typeof raw.ollama === 'object' ? raw.ollama : {}
  ) as Record<string, unknown>
  return {
    ai: {
      provider: aiProvider(rawAI.provider),
      baseURL: text(rawAI.baseURL),
      model: text(rawAI.model),
      visionModel: text(rawAI.visionModel),
      consentPreview: rawAI.consentPreview !== false,
      hasKey: rawAI.hasKey === true,
    },
    ollama: {
      detected: rawOllama.detected === true,
      models: Array.isArray(rawOllama.models)
        ? rawOllama.models.filter((m): m is string => typeof m === 'string' && m.trim() !== '')
        : [],
    },
  }
}

export type CoreEvent = {
  ts: string
  session: string
  kind: string
  path?: string
  risk?: number
  level?: number
  reason?: string
  /** The client a gateway outcome belongs to, when the gateway knows it. */
  client?: string
  /** The app the event was relayed for (only on /api/perimeter/stream). */
  appId?: number
}

/** One client at the gateway, grouped by address + user agent (contract §1). */
export type PerimeterClientState = 'stopped' | 'watching' | 'visitor' | 'allowed' | 'selftest'

export type PerimeterClient = {
  id: string
  ipHash: string
  ua: string
  /** A short readable name for the user agent: "Chrome 131", "python-httpx", "curl". */
  uaLabel: string
  state: PerimeterClientState
  level: number
  /** Up to three top reasons, already in plain words. */
  why: string[]
  firstSeen: string
  lastSeen: string
  requests: number
  sessions: number
  records: number
  /** The records limit that applies to this client. */
  budget: number
  lastPath: string
  topPaths: { path: string; count: number }[]
  marksServed: number
  attacks: number
  policy: 'browser' | 'api'
  allowedUntil?: string
}

export type PerimeterClientEvent = {
  ts: string
  kind: string
  path?: string
  reason?: string
  level?: number
}

export type PerimeterMark = {
  ts: string
  clientId?: string
  session?: string
  canary: string
  /** The served id/value the ledger recorded, or "" when it did not record one. */
  served: string
  path?: string
}

/** One client plus the evidence behind it, for the drawer. */
export type PerimeterClientDetail = PerimeterClient & {
  timeline: PerimeterClientEvent[]
  marks: PerimeterMark[]
}

export type PerimeterClientsAnswer = { clients: PerimeterClient[]; window: string }

export type PerimeterBucket = {
  t: string
  requests: number
  records: number
  stopped: number
  marks: number
  attacks: number
}

export type PerimeterActivity = {
  window: string
  bucketSeconds: number
  buckets: PerimeterBucket[]
}

export type PerimeterBundle = {
  app: string
  source: 'configured' | 'discovered' | 'honest-only'
  rotation: string
  signedAt: string
  /** The loaded bundle's signature; "" when the gateway serves no signed bundle. */
  signature: string
  decoys: number
  verified: boolean
}

export type PerimeterLast15m = {
  clients: number
  requests: number
  records: number
  stopped: number
  marks: number
  attacks: number
}

/** The gateway's /status answer, relayed by the core. */
export type PerimeterStatus = {
  app: string
  listen: string
  upstream: string
  publicUrl: string
  startedAt: string
  version: string
  upstreamUp: boolean
  lastRequestAt?: string
  bundle: PerimeterBundle
  model: { n: number; auc: number; source: string }
  routes: PerimeterRouteConfig[]
  budget: { recordsPerSession: number; recordsPerIPDay: number }
  last15m: PerimeterLast15m
}

export type PerimeterTarget = {
  id: number
  appId: number
  kind: 'local' | 'remote'
  adminUrl: string
  publicUrl: string
  certSha256: string
  lastOkAt?: string
  lastError?: string
  connected: boolean
}

export type PerimeterNeedsYou = {
  kind:
    | 'not_connected'
    | 'gateway_down'
    | 'upstream_down'
    | 'bypass'
    | 'stale_bundle'
    | 'honest_only'
    | 'tooling'
    | string
  text: string
  /** What the button does: "Allow", "Run self-test", "Re-sign bundle", "Connect". */
  action: string
  /** For a "tooling" need: the one client the Allow action may allow. */
  clientId?: string
  /** The client's readable name, for the confirmation. */
  label?: string
}

/** One app's Perimeter state: what it points at, and what needs the user. */
export type PerimeterOverview = {
  target: PerimeterTarget | null
  connected: boolean
  status: PerimeterStatus | null
  needsYou: PerimeterNeedsYou[]
  /** False when the app has neither a URL nor a target: nothing to put a gateway in front of. */
  hasServer: boolean
  /** The app's last self-test, when the core reports it. */
  lastSelftest?: { result: PerimeterSelfTest; at: string } | null
}

export type PerimeterSelfTestStep = { what: string; result: string; ok: boolean }

/** The core's scripted copier, run through the gateway. */
export type PerimeterSelfTest = {
  pass: boolean
  throughGateway: boolean
  bypass: boolean
  firstAction: string
  recordsAtStop: number
  marksServed: number
  durationMs: number
  steps: PerimeterSelfTestStep[]
}

export type PerimeterPackageResult = {
  targetId: number
  dir: string
  files: string[]
  certSha256: string
  steps: string[]
}

/** PATCH /targets/{id} answers the gateway status on success; a 400 carries plain words. */
export type PerimeterTargetPatch = PerimeterStatus

export type PerimeterLadder = { decoy_links: boolean; maze: boolean; tarpit: boolean }

export type PerimeterRouteConfig = { prefix: string; mode: 'browser' | 'api' }

export type PerimeterBudgetConfig = { records_per_session: number; records_per_ip_day: number }

/**
 * The gateway's /config body (perimeter.yaml). Only the fields the Policy panel reads
 * and writes are named; the rest is kept so a save never drops what it did not touch.
 */
export type PerimeterConfig = {
  listen: string
  upstream: string
  admin: string
  thresholds: number[]
  ladder: PerimeterLadder
  budget: PerimeterBudgetConfig
  routes: PerimeterRouteConfig[]
  app: string
  public_url: string
  maze_bundle: string
  alerts?: { webhook_url: string; min_interval_minutes: number }
  data_dir?: string
}

export type PerimeterConfigPatch = {
  thresholds?: number[]
  ladder?: Partial<PerimeterLadder>
  budget?: Partial<PerimeterBudgetConfig>
  routes?: PerimeterRouteConfig[]
}

/** PUT answers the effective config; `saved` says whether it reached the config file. */
export type PerimeterConfigSave = PerimeterConfig & { saved?: boolean }

export type PerimeterAlertType = 'stopped' | 'mark' | 'attack' | 'gateway_down'

/** Desktop alert settings, stored by the core as a type -> on/off map. */
export type PerimeterAlerts = {
  desktop: boolean
  types: Partial<Record<PerimeterAlertType, boolean>>
  quietStart: string
  quietEnd: string
}

export type PerimeterAlertsPatch = {
  desktop?: boolean
  types?: Partial<Record<PerimeterAlertType, boolean>>
  quietStart?: string
  quietEnd?: string
}


/** One agent's line in the attack transcript: who acted, and what it proved. */
export type VantageStep = {
  agent: string
  /** The operator's name, so the transcript reads like a team. */
  name?: string
  /** The one job that operator does. */
  role?: string
  title: string
  detail: string
  at: string
  findings: number
}

/** One operator's identity: the handle on the wire, the name a person reads. */
export type VantageTeamMember = {
  handle: string
  name: string
  role: string
  does: string
  voice: string
  order: number
  lead: string
}

/** What one operator did in a run. */
export type VantageTelemetry = {
  handle: string
  name: string
  role: string
  order: number
  filed: number
  closed: number
  proven: number
  spent: number
  budget: number
  outcome: 'worked' | 'idle' | 'blocked'
}

/** One row of the coverage ledger: what the run reached, exercised or skipped. */
export type VantageCoverageRow = {
  kind: string
  state: string
  detail?: string
}

/** One operator's spend against the reserve the Verifier kept. */
export type VantageLedgerRow = {
  operator: string
  spent: number
  cap: number
  share: number
}

/** One lead the run filed, with the reason it closed. */
export type VantageLeadRow = {
  id: number
  operator: string
  class: string
  title: string
  status: string
  reason?: string
}

/** The differential that proved a finding, and the Verifier's answer to it. */
export type VantageEvidence = {
  baseline?: string
  payload?: string
  delta?: string
  replay?: string
  replayed?: boolean
  verdict?: string
  verifierNote?: string
}

/** One ordered remediation step a coding agent can execute. */
export type VantagePlanStep = {
  rank: number
  title: string
  closes: string[]
  severity: VantageSeverity
  tier: string
  action: string
  verify: string
  mechanical: boolean
  where?: string
}

/** The machine-readable half of the report. */
export type VantageFixPlan = {
  steps: VantagePlanStep[]
  confirmed: number
  likely: number
  tentative: number
  mechanical: number
  notPlanned: number
  why?: string
}

export type VantageSeverity = 'critical' | 'high' | 'medium' | 'low'

/** The layers the simulation reports on; the first eleven are live probes. */
export type VantageCategory =
  | 'headers'
  | 'cookies'
  | 'tls'
  | 'cors'
  | 'injection'
  | 'redirect'
  | 'traversal'
  | 'exposure'
  | 'disclosure'
  | 'methods'
  | 'rate_limit'
  | 'client_secret'
  | 'logic_in_client'
  | 'sourcemap'
  | 'endpoint_map'
  | 'prompt_leak'
  | 'debug_artifact'
  | 'authz'
  | 'csrf'
  | 'ssrf'
  | 'jwt'
  | 'host_header'
  | 'graphql'
  | 'mass_assignment'
  | 'stored_xss'
  | 'login'

/** One weakness. "confirmed" came from a probe's own response; "likely" is an absence. */
export type VantageFinding = {
  id: string
  severity: VantageSeverity
  category: VantageCategory
  title: string
  evidence: string
  impact: string
  fix: string
  location: { url?: string; file?: string; line?: number; param?: string }
  confidence: 'confirmed' | 'likely'
  cwe?: string
  /** True when a folder app has a patch the core can build for this finding. */
  autofix: boolean
  /** Dragnet's id for a static finding the simulation borrowed. */
  originId?: string
  /** The proof: two exchanges and the difference between them. */
  proof?: VantageEvidence
  /** Stable identity across runs: the same weakness keeps the same string. */
  fingerprint?: string
  /** This row's life, as the run that produced it saw it. */
  status?: VantageFindingStatus
}

export type VantageReport = {
  target: string
  /** How the run looked at the app: live url, source folder, or both. */
  kind: 'url' | 'folder' | 'url+folder'
  /** "standard" reads the surface; "deep" also runs active exploitation checks. */
  mode?: 'standard' | 'deep' | 'intrusive'
  started: string
  finished: string
  duration: number
  requests: number
  steps: VantageStep[]
  findings: VantageFinding[]
  score: number
  summary: string
  model?: string
  notes?: string[]
  /** The header a credential was sent in ("Cookie", "Authorization"); absent when anonymous. */
  session?: string
  /** True when the app refused the credential: the run saw the logged-out app. */
  sessionRejected?: boolean
  /**
   * Every hypothesis the run filed, with its owner and the reason it closed. A
   * report that says only "we tested authorization" hides that half the queue ran
   * out of budget; this says which half.
   */
  leads?: VantageLeadRow[]
  /** What the run reached, exercised and skipped. */
  coverage?: VantageCoverageRow[]
  /** What each operator spent, against the reserve. */
  ledger?: VantageLedgerRow[]
  /** The routes the source declared, as JSON text. */
  routes?: string
  routeCount?: number
  /** The ordered plan, as JSON text: what a coding agent executes. */
  plan?: string
  /** One row per operator with the work it did. */
  team?: VantageTelemetry[]
  /** Who each operator is. */
  roster?: VantageTeamMember[]
}

/** The polling answer: steps stream while running, report appears at the end. */
export type VantageStatus = {
  id: string
  appId: number
  status: 'running' | 'done' | 'error'
  steps: VantageStep[]
  report?: VantageReport
  error?: string
  /** Set when the run finished but its report could not be stored. */
  warning?: string
  storedId?: number
  /** What this run changed in the app's finding set. Absent while running. */
  diff?: { new: number; open: number; fixed: number; reopened: number }
  /** True when the app had a stored session when this run started. */
  hasAuth?: boolean
}

/** A finding's life across runs. "new" and "reopened" are what this run saw. */
export type VantageFindingStatus =
  | 'new'
  | 'open'
  | 'reopened'
  | 'acknowledged'
  | 'fixed'
  | 'false_positive'

/** One weakness on the app's lifetime list, not one row of one report. */
export type VantageFindingRow = {
  id: number
  appId: number
  fingerprint: string
  severity: VantageSeverity
  category: VantageCategory
  title: string
  evidence: string
  location: string
  surface?: 'url' | 'file'
  confidence?: string
  autofix: boolean
  status: Exclude<VantageFindingStatus, 'new' | 'reopened'>
  firstSeen: string
  lastSeen: string
  firstRun?: number
  lastRun?: number
  resolved?: string
  reopened?: boolean
  /** The last verification's answer: did the fix hold? */
  verdict?: 'closed' | 'still_open' | 'error'
  verifiedAt?: string
}

/** One app's posture. A nil score means "not measured", not "perfect". */
export type PostureSnapshot = {
  appId: number
  appName: string
  exposure: number | null
  defense: number | null
  inputs: PostureInputs
  pressure?: string
  taken: string
}

export type PostureInputs = {
  attack?: { runId: number; score: number; mode: string; findings: number; at: string }
  openFindings: PostureCounts
  leaks: PostureCounts
  canaries: number
  canariesSeen: number
  clones: number
  gatewayEvents: number
  gatewayBlocked: number
  witnessed: boolean
  lastRun?: string
  lastLeak?: string
}

export type PostureCounts = {
  critical: number
  high: number
  medium: number
  low: number
  total: number
}

/** One thing that happened to the app, from any feature. */
export type PostureTimelineEntry = {
  at: string
  kind: 'attack' | 'leak' | 'clone' | 'canary' | 'gateway' | 'witness'
  detail: string
  bad?: boolean
  good?: boolean
}

/** How a public target proves the operator may test it. */
export type VantageOwnership = {
  appId: number
  token?: string
  filePath: string
  fileBody?: string
  dnsName?: string
  dnsValue?: string
  verified: boolean
  reason?: string
  needsProof: boolean
}

/** One verification's answer for one finding. */
export type VantageVerifyVerdict = {
  fingerprint: string
  title: string
  verdict: 'closed' | 'still_open' | 'error'
  detail?: string
}

/** The result of a verification run. */
export type VantageVerifyResult = {
  runId: string
  target: string
  mode: string
  requests: number
  duration: number
  verdicts: VantageVerifyVerdict[]
  summary: string
}

export type VantageRunSummary = {
  id: number
  appId: number
  target: string
  kind: string
  created: string
  score: number
  findings: number
}

/** What a stored credential looks like from outside: metadata, never the value. */
export type VantageAuthMeta = {
  appId: number
  slot: 'cookie' | 'bearer'
  header?: string
  created: string
  updatedAt: string
}

/** One patch the core built for a finding, before anything is written. */
export type VantageFix = {
  id: string
  title: string
  kind: string
  summary: string
  findingIds: string[]
  path: string
  files: string[]
  diff: string
}

export type VantageFixResult = {
  applied: boolean
  files: string[]
  /** Present only when the batch was committed on a branch of its own. */
  branch?: string
  from?: string
  fixes: VantageFix[]
}

export class CoreError extends Error {
  status: number
  /** The response body, when the caller needs the verdict (e.g. Maze's 422). */
  body: unknown
  constructor(status: number, message: string, path: string, body?: unknown) {
    super(message || `${path} -> ${status}`)
    this.status = status
    this.body = body
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(CORE + path, {
    headers: { 'Content-Type': 'application/json' },
    ...init,
  })
  if (!res.ok) {
    const body = await res.json().catch(() => ({ error: res.statusText }))
    throw new CoreError(res.status, body.error ?? res.statusText, path, body)
  }
  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

export const api = {
  health: () => request<{ ok: boolean; version?: string }>('/api/health'),
  listApps: () => request<CoreApp[]>('/api/apps'),
  addApp: (input: {
    name: string
    kind: 'web' | 'desktop'
    url?: string
    root?: string
    license?: string
    contact?: string
  }) => request<CoreApp>('/api/apps', { method: 'POST', body: JSON.stringify(input) }),
  removeApp: (id: number) => request<void>(`/api/apps/${id}`, { method: 'DELETE' }),
  /** Patch one app. Only the fields the caller sets are changed. */
  updateApp: (
    id: number,
    patch: { license?: string; contact?: string; name?: string },
  ) =>
    request<CoreApp>(`/api/apps/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),
  scan: (appId: number, opts?: { ai?: boolean; consent?: boolean }) =>
    request<ScanReport>('/api/dragnet/scan', {
      method: 'POST',
      body: JSON.stringify({ appId, ...opts }),
    }),
  report: (appId: number) => request<ScanReport>(`/api/dragnet/report?appId=${appId}`),
  // The AI routes are newer than the scan route: a core that predates them
  // answers 404 (or 501 while unfinished). useAIStatus and ConsentDialog treat
  // both as "not available yet" and say so, so Dragnet stays rule-only instead
  // of breaking.
  aiStatus: () => request<AIStatus>('/api/ai/status'),
  // Settings routes are newer still. A core built before them answers 404 (and
  // an unfinished one 501); useSettings names that state instead of failing.
  // PUT with an empty apiKey keeps the key the core already stored.
  getSettings: () => request<unknown>('/api/settings').then(normaliseSettings),
  putSettings: (ai: AISettingsUpdate) =>
    request<unknown>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify({ ai }),
    }).then(normaliseSettings),
  consent: (appId: number) =>
    request<Consent>('/api/dragnet/consent', {
      method: 'POST',
      body: JSON.stringify({ appId }),
    }),
  // A core built before these routes existed answers 404 (and an unfinished one
  // 501); request() turns both into a CoreError, and Dragnet.tsx shows it inline.
  fixPreview: (appId: number, findingId: string) =>
    request<FixPreview>('/api/dragnet/fix/preview', {
      method: 'POST',
      body: JSON.stringify({ appId, findingId }),
    }),
  /** One app's target, live gateway status and the items that need the user. */
  perimeterOverview: (app?: number | null) =>
    request<PerimeterOverview>(
      `/api/perimeter/overview${app !== undefined && app !== null ? `?app=${app}` : ''}`,
    ),
  perimeterTargets: () => request<PerimeterTarget[]>('/api/perimeter/targets'),
  /** Write the compose package on this machine and remember its pending remote target. */
  perimeterPackage: (body: {
    appId: number
    dir: string
    upstream?: string
    adminHost?: string
  }) =>
    request<PerimeterPackageResult>('/api/perimeter/package', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Point a pending target at the server and prove the certificate and token answer. */
  perimeterPatchTarget: (id: number, body: { adminUrl: string; publicUrl: string }) =>
    request<PerimeterTargetPatch>(`/api/perimeter/targets/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    }),
  perimeterDeleteTarget: (id: number) =>
    request<void>(`/api/perimeter/targets/${id}`, { method: 'DELETE' }),
  /** `window` is one of 15m/1h/24h/7d; `all` also returns self-test sessions. */
  perimeterClients: (app: number, window: string, all = false) =>
    request<PerimeterClientsAnswer>(
      `/api/perimeter/clients?app=${app}&window=${encodeURIComponent(window)}&all=${all ? 1 : 0}`,
    ),
  perimeterClient: (app: number, id: string) =>
    request<PerimeterClientDetail>(
      `/api/perimeter/clients/${encodeURIComponent(id)}?app=${app}`,
    ),
  perimeterActivity: (app: number, window: string) =>
    request<PerimeterActivity>(
      `/api/perimeter/activity?app=${app}&window=${encodeURIComponent(window)}`,
    ),
  /** `hours` defaults to 168 on the gateway: seven days. */
  perimeterAllow: (app: number, clientId: string, hours?: number) =>
    request<unknown>('/api/perimeter/allow', {
      method: 'POST',
      body: JSON.stringify(hours === undefined ? { app, clientId } : { app, clientId, hours }),
    }),
  perimeterForget: (app: number, clientId: string) =>
    request<unknown>('/api/perimeter/forget', {
      method: 'POST',
      body: JSON.stringify({ app, clientId }),
    }),
  perimeterConfig: (app: number) => request<PerimeterConfig>(`/api/perimeter/config?app=${app}`),
  perimeterPutConfig: (app: number, patch: PerimeterConfigPatch) =>
    request<PerimeterConfigSave>(`/api/perimeter/config?app=${app}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    }),
  perimeterMarks: (app: number) =>
    request<{ marks: PerimeterMark[] }>(`/api/perimeter/marks?app=${app}`),
  /** Run the core's scripted copier through the gateway; the answer is the whole test. */
  perimeterSelftest: (app: number) =>
    request<PerimeterSelfTest>('/api/perimeter/selftest', {
      method: 'POST',
      body: JSON.stringify({ app }),
    }),
  perimeterAlerts: () => request<PerimeterAlerts>('/api/perimeter/alerts'),
  perimeterPutAlerts: (patch: PerimeterAlertsPatch) =>
    request<PerimeterAlerts>('/api/perimeter/alerts', {
      method: 'PUT',
      body: JSON.stringify(patch),
    }),
  fixApply: (appId: number, findingId: string, opts?: { branch?: boolean }) =>
    request<ApplyResult>('/api/dragnet/fix/apply', {
      method: 'POST',
      body: JSON.stringify({ appId, findingId, ...opts }),
    }),
  // The agent routes are newer than the shell: a core built before them answers
  // 404 (and an unfinished one 501). Callers show that inline.
  agents: () => request<AgentsResponse>('/api/agents'),
  /** One session with the user's own coding agent: `items`, or `analyze: true`. */
  agentLaunch: (appId: number, opts: AgentLaunchOptions) =>
    request<AgentLaunchResult>('/api/agent/launch', {
      method: 'POST',
      body: JSON.stringify({
        appId,
        agent: opts.agent,
        ...(opts.items && opts.items.length > 0 ? { items: opts.items } : {}),
        ...(opts.analyze ? { analyze: true } : {}),
        ...(opts.model?.trim() ? { model: opts.model.trim() } : {}),
        ...(opts.dryRun ? { dryRun: true } : {}),
      }),
    }),
  /** Every change this app still needs, grouped by section by the caller. */
  agentPending: (appId: number) =>
    request<{ items: PendingItem[] }>(`/api/agent/pending?appId=${appId}`),
  dragnetHistory: (appId: number, limit = 30) =>
    request<ScanPoint[]>(`/api/dragnet/history?appId=${appId}&limit=${limit}`),
  dragnetApplyAll: (appId: number, opts?: { branch?: boolean }) =>
    request<ApplyAllResult>('/api/dragnet/fix/apply-all', {
      method: 'POST',
      body: JSON.stringify({ appId, ...opts }),
    }),
  /** Read-only: what apply-all would do for this app. Writes nothing. */
  dragnetFixPlan: (appId: number) =>
    request<FixPlan>('/api/dragnet/fix/plan', {
      method: 'POST',
      body: JSON.stringify({ appId }),
    }),
  // Dismissal routes are newer than the shell: a core built before them answers
  // 404 (and an unfinished one 501). DismissFindingDialog and DismissedList show that inline.
  dragnetDismiss: (appId: number, findingId: string, reason?: string, kind: DismissKind = 'false_positive') =>
    request<DismissResult>('/api/dragnet/dismiss', {
      method: 'POST',
      body: JSON.stringify({ appId, findingId, reason, kind }),
    }),
  dragnetRestore: (appId: number, fingerprint: string) =>
    request<RestoreResult>('/api/dragnet/restore', {
      method: 'POST',
      body: JSON.stringify({ appId, fingerprint }),
    }),
  dragnetDismissed: (appId: number) =>
    request<DismissedFinding[]>(`/api/dragnet/dismissed?appId=${appId}`),
  // Rotation routes are newer than the shell: a core built before them answers
  // 404 (and an unfinished one 501). RotationPanel hides itself on those.
  dragnetRotations: (appId: number) => request<RotationsResult>(`/api/dragnet/rotations?appId=${appId}`),
  /** Only a person marks a key rotated, through this UI; an agent cannot attest its own fix. */
  dragnetRotated: (appId: number, fingerprint: string, kind: 'rotated' | 'not_a_secret' = 'rotated') =>
    request<void>('/api/dragnet/rotated', {
      method: 'POST',
      body: JSON.stringify({ appId, fingerprint, kind }),
    }),
  // Fortify routes are newer than the shell: a core built before them answers
  // 404 (and an unfinished one 501). ProtectionsPanel renders nothing on a 404
  // and says so for anything else.
  fortifyPlan: (appId: number) => request<FortifyPlan>(`/api/fortify/plan?appId=${appId}`),
  fortifySaveSettings: (
    appId: number,
    input: { canonicalUrl: string; contact: string; license: string },
  ) =>
    request<FortifyPlan>('/api/fortify/settings', {
      method: 'PUT',
      body: JSON.stringify({ appId, ...input }),
    }),
  /** Read-only: what one protection would write, built from the tree as it is now. */
  fortifyPreview: (appId: number, id: string) =>
    request<FortifyPreview>('/api/fortify/preview', {
      method: 'POST',
      body: JSON.stringify({ appId, id }),
    }),
  fortifyApply: (appId: number, ids: string[], opts?: { branch?: boolean; hash?: string }) =>
    request<FortifyApplyResult>('/api/fortify/apply', {
      method: 'POST',
      body: JSON.stringify({ appId, ids, ...opts }),
    }),
  /** A person publishes trap content here; the core lints it and answers 422 when it blocks. */
  fortifyPublishTrap: (appId: number) =>
    request<TrapPublish>('/api/fortify/trap/publish', {
      method: 'POST',
      body: JSON.stringify({ appId }),
    }),
  // Witness routes are newer than the shell: a core built before them answers
  // 404 (and an unfinished one 501). Witness.tsx shows both inline as "not in
  // this build yet", so the screen never disappears behind an error.
  witnessSnapshot: (appId: number) =>
    request<WitnessView>('/api/witness/snapshot', {
      method: 'POST',
      body: JSON.stringify({ appId }),
    }),
  witnessBundles: (appId: number) => request<WitnessView[]>(`/api/witness/bundles?appId=${appId}`),
  witnessVerify: (appId: number, bundleId: number) =>
    request<VerifyResult>('/api/witness/verify', {
      method: 'POST',
      body: JSON.stringify({ appId, bundleId }),
    }),
  witnessBundle: (appId: number, bundleId: number) =>
    request<WitnessBundle>(`/api/witness/bundle?appId=${appId}&bundleId=${bundleId}`),

  // ---- Evidence pack ----
  // One signed zip that answers "who copied us": marks, the session that
  // received them, and the witness bundle proving the marks came first.
  witnessEvidenceList: (appId: number) =>
    request<EvidenceSummary[]>(`/api/witness/evidence/list?appId=${appId}`),
  witnessEvidenceCreate: (input: {
    appId: number
    suspect: { root?: string; url?: string; text?: string }
    bundleId?: number
  }) =>
    request<EvidenceCreated>('/api/witness/evidence', {
      method: 'POST',
      body: JSON.stringify(input),
    }),
  witnessEvidenceVerify: (id: string) =>
    request<EvidenceVerify>('/api/witness/evidence/verify', {
      method: 'POST',
      body: JSON.stringify({ id }),
    }),
  /** The pack as a download. The caller decides the file name. */
  witnessEvidenceBlob: async (id: string): Promise<Blob> => {
    const res = await fetch(`${CORE}/api/witness/evidence?id=${encodeURIComponent(id)}`)
    if (!res.ok) throw new CoreError(res.status, res.statusText, '/api/witness/evidence')
    return res.blob()
  },
  // Maze routes are newer still: a core built before them answers 404 (and an
  // unfinished one 501). Maze.tsx says so inline rather than failing the screen.
  mazeDraft: (appId: number) =>
    request<MazeDraft>('/api/maze/draft', {
      method: 'POST',
      body: JSON.stringify({ appId }),
    }),
  mazeApprove: (appId: number) =>
    request<MazeApproval>('/api/maze/approve', {
      method: 'POST',
      body: JSON.stringify({ appId }),
    }),
  // 404 here is the normal state before the first approval, not an error.
  mazeBundle: (appId: number) => request<MazeBundle>(`/api/maze/bundle?appId=${appId}`),
  /** One read for the whole screen: gateway, published content, repo leaks, served checks and results. */
  mazeStatus: (appId: number) => request<MazeStatus>(`/api/maze/status?appId=${appId}`),
  // Tripwire routes are newer than the shell: a core built before them answers
  // 404 (and an unfinished one 501). Tripwire.tsx says so inline instead of
  // failing the screen.
  tripwireCanaries: (appId: number) =>
    request<Canary[]>(`/api/tripwire/canaries?appId=${appId}`),
  // Without regenerate the core keeps what an app already has; with it the old
  // canaries are retired and a new set is written. The answer names how the set
  // was made: by the model from the app, or from templates.
  // Consent is this request's permission to call a hosted model, the same rule
  // Dragnet's scan follows: a cloud provider runs only with it, and a local one
  // needs none, so the screen sends it only when the install's preview setting
  // lets a cloud call happen without another prompt.
  tripwireGenerate: (
    appId: number,
    opts?: { regenerate?: boolean; ai?: boolean; consent?: boolean },
  ) =>
    request<TripwireGenerate>('/api/tripwire/generate', {
      method: 'POST',
      body: JSON.stringify({ appId, ai: true, ...opts }),
    }),
  /** What the marks do once the app ships: a build (or a live fetch) reads them back out. */
  tripwireCheck: (appId: number, opts?: { build?: boolean }) =>
    request<TripwireCheck>('/api/tripwire/check', {
      method: 'POST',
      body: JSON.stringify({ appId, build: true, ...opts }),
    }),
  tripwirePreview: (appId: number) =>
    request<TripwirePatch>('/api/tripwire/patch/preview', {
      method: 'POST',
      body: JSON.stringify({ appId }),
    }),
  tripwireApply: (appId: number, opts?: { branch?: boolean; diffHash?: string }) =>
    request<TripwireApply>('/api/tripwire/patch/apply', {
      method: 'POST',
      body: JSON.stringify({ appId, ...opts }),
    }),
  // Path input (a file or folder) is CLI-only; the UI decodes pasted text.
  tripwireDecode: (text: string) =>
    request<Decoded>('/api/tripwire/decode', {
      method: 'POST',
      body: JSON.stringify({ text }),
    }),
  // Lineup routes are newer than the shell: a core built before them answers
  // 404 (and an unfinished one 501). Lineup.tsx says so inline instead of
  // failing the screen.
  // originalUrl is the original's live address: a folder app has no url of its
  // own, yet capture still walks the original in a browser. `caseId` files the
  // run under an existing case; without it the core creates or finds one.
  lineupRun: (input: {
    appId: number
    caseId?: number
    originalUrl?: string
    suspect: LineupSuspect
    ai?: boolean
    consent?: boolean
  }) =>
    request<LineupReport>('/api/lineup/run', {
      method: 'POST',
      body: JSON.stringify(input),
    }),
  lineupReports: (appId: number) =>
    request<LineupSummary[]>(`/api/lineup/reports?appId=${appId}`),
  lineupReport: (id: number) => request<LineupReport>(`/api/lineup/report?id=${id}`),
  lineupCases: (appId: number) => request<LineupCase[]>(`/api/lineup/cases?app=${appId}`),
  lineupCase: (id: number) => request<LineupCaseDetail>(`/api/lineup/cases/${id}`),
  createLineupCase: (input: {
    appId: number
    suspect: LineupSuspect
    title?: string
    source?: LineupCaseSource
    sourceRef?: string
  }) =>
    request<LineupCase>('/api/lineup/cases', {
      method: 'POST',
      body: JSON.stringify(input),
    }),
  patchLineupCase: (id: number, patch: { status?: LineupCaseStatus; title?: string }) =>
    request<LineupCase>(`/api/lineup/cases/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),
  deleteLineupCase: (id: number) =>
    request<void>(`/api/lineup/cases/${id}`, { method: 'DELETE' }),
  // The family preview the Compare form shows before anything runs.
  lineupMarks: (appId: number) => request<LineupMarksPreview>(`/api/lineup/marks?app=${appId}`),
  lineupHost: (url: string) => request<LineupHost>(`/api/lineup/host?url=${encodeURIComponent(url)}`),
  lineupChannels: () => request<LineupChannel[]>('/api/lineup/channels'),
  // A 409 carries `{error, next}`: not enough strength to draft yet.
  lineupNotice: (input: { caseId: number; reportId: number; channel: string }) =>
    request<LineupNoticeResult>('/api/lineup/notice', {
      method: 'POST',
      body: JSON.stringify(input),
    }),
  /**
   * Saves the text the user edited in the dialog and answers the recomputed
   * missing fields (profile/case fields still empty, plus any `[…]` placeholder
   * left in the body). Call it before copying and before marking sent.
   */
  lineupNoticeUpdate: (id: number, patch: { subject: string; body: string }) =>
    request<LineupNoticeResult>(`/api/lineup/notice/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),
  lineupNoticeSent: (id: number) =>
    request<LineupNotice>(`/api/lineup/notice/${id}/sent`, { method: 'POST' }),
  lineupProfile: () => request<LineupProfile>('/api/lineup/profile'),
  saveLineupProfile: (profile: LineupProfileUpdate) =>
    request<LineupProfile>('/api/lineup/profile', {
      method: 'PUT',
      body: JSON.stringify(profile),
    }),
  // The evidence pack is a zip, not JSON: fetch it whole so the browser saves
  // exactly what the core built. Names are opaque to the UI.
  lineupExport: async (id: number): Promise<Blob> => {
    const res = await fetch(`${CORE}/api/lineup/export?id=${id}`)
    if (!res.ok) {
      const body = await res.json().catch(() => ({ error: res.statusText }))
      throw new CoreError(res.status, body.error ?? res.statusText, '/api/lineup/export')
    }
    return res.blob()
  },
  // Screenshots are served by the core for one report; the <img> uses this URL.
  lineupShotURL: (id: number, name: string) =>
    `${CORE}/api/lineup/shot?id=${id}&name=${encodeURIComponent(name)}`,

  // Nightscope routes are newer than the shell: a core built before them
  // answers 404, and Nightscope.tsx says so inline instead of failing.
  // Hits and runs come from the store, so they load with Nucleus down; only
  // run and status need the scheduler process.
  nightscopeHits: (appId: number, limit?: number) =>
    request<NightscopeHit[]>(
      `/api/nightscope/hits?appId=${appId}${limit ? `&limit=${limit}` : ''}`,
    ),
  nightscopeRuns: (appId: number, limit?: number) =>
    request<NightscopeRun[]>(
      `/api/nightscope/runs?appId=${appId}${limit ? `&limit=${limit}` : ''}`,
    ),
  nightscopeStatus: () => request<NightscopeStatus>('/api/nightscope/status'),
  nightscopeRun: (appId: number) =>
    request<NightscopeRunResult>('/api/nightscope/run', {
      method: 'POST',
      body: JSON.stringify({ appId }),
    }),
  nightscopeSettings: () => request<NightscopeSettings>('/api/nightscope/settings'),
  nightscopeSave: (input: NightscopeSettingsUpdate) =>
    request<NightscopeSettings>('/api/nightscope/settings', {
      method: 'PUT',
      body: JSON.stringify(input),
    }),
  nightscopeStartTrial: () =>
    request<NightscopeSettings>('/api/nightscope/trial', {
      method: 'POST',
      body: '{}',
    }),
  nightscopeTestWebhook: () =>
    request<{ ok: boolean; webhookHost: string }>('/api/nightscope/test-webhook', {
      method: 'POST',
      body: JSON.stringify({}),
    }),
  nightscopeOpenInLineup: (hitId: number) =>
    request<NightscopeSuspect>('/api/nightscope/open-in-lineup', {
      method: 'POST',
      body: JSON.stringify({ hitId }),
    }),

  // Carbon v2 routes. Long work is one job per app; every POST answers with the
  // job to poll (a second start while running is a 409 that carries the live
  // one). A core built before these routes answers 404, and Carbon.tsx says so.
  carbonScan: (appId: number, consent?: boolean) =>
    request<CarbonJob>('/api/carbon/scan', {
      method: 'POST',
      body: JSON.stringify({ appId, ...(consent ? { consent: true } : {}) }),
    }),
  carbonMeasure: (appId: number) =>
    request<CarbonJob>('/api/carbon/measure', {
      method: 'POST',
      body: JSON.stringify({ appId }),
    }),
  carbonVerify: (appId: number, ids?: string[]) =>
    request<CarbonJob>('/api/carbon/verify', {
      method: 'POST',
      body: JSON.stringify(ids && ids.length > 0 ? { appId, ids } : { appId }),
    }),
  carbonJob: (appId: number) => request<CarbonJob>(`/api/carbon/job?appId=${appId}`),
  carbonPlan: (appId: number) => request<CarbonPlan>(`/api/carbon/plan?appId=${appId}`),
  carbonMeasurements: (appId: number) =>
    request<CarbonMeasurement[]>(`/api/carbon/measurements?appId=${appId}`),
  carbonVerifyResult: (appId: number) =>
    request<CarbonVerifyResult>(`/api/carbon/verify?appId=${appId}`),


  // Vantage routes are newer than the shell: a core built before them answers
  // 404, and the screen says so inline. A run is asynchronous, so the UI polls
  // its status; steps stream into the transcript as the agents finish.
  vantageRun: (appId: number, opts?: { ai?: boolean; consent?: boolean; deep?: boolean; intrusive?: boolean; browser?: boolean }) =>
    request<VantageStatus>('/api/vantage/run', {
      method: 'POST',
      body: JSON.stringify({ appId, ...opts }),
    }),
  vantageStatus: (id: string) =>
    request<VantageStatus>(`/api/vantage/run?id=${encodeURIComponent(id)}`),
  vantageRuns: (appId: number, limit?: number) =>
    request<VantageRunSummary[]>(
      `/api/vantage/runs?appId=${appId}${limit ? `&limit=${limit}` : ''}`,
    ),
  /** Where credentials live on this machine, and every app that has one. */
  vantageAuth: () =>
    request<{ available: boolean; backend: string; entries?: VantageAuthMeta[]; reason?: string }>(
      '/api/vantage/auth',
    ),
  /** Whether one app has a credential, and in which header. Never the value. */
  vantageAuthFor: (appId: number) =>
    request<{ hasAuth: boolean; slots: VantageAuthMeta[]; backend?: string }>(
      `/api/vantage/auth/${appId}`,
    ),
  vantageSetAuth: (appId: number, input: { slot: 'cookie' | 'bearer'; value: string; header?: string }) =>
    request<VantageAuthMeta>(`/api/vantage/auth/${appId}`, {
      method: 'PUT',
      body: JSON.stringify(input),
    }),
  vantageClearAuth: (appId: number, slot?: 'cookie' | 'bearer') =>
    request<void>(`/api/vantage/auth/${appId}${slot ? `?slot=${slot}` : ''}`, { method: 'DELETE' }),
  /** One app's posture: what it gives away, what defended it, what to do next. */
  posture: (appId: number) => request<PostureSnapshot>(`/api/posture/${appId}`),
  postureTimeline: (appId: number, limit?: number) =>
    request<PostureTimelineEntry[]>(
      `/api/posture/${appId}/timeline${limit ? `?limit=${limit}` : ''}`,
    ),
  /** The token an app publishes, and whether its proof was found. */
  vantageOwnership: (appId: number) =>
    request<VantageOwnership>(`/api/vantage/ownership/${appId}`),
  /** Mint the token if there is none, and answer the instructions. */
  vantageMintOwnership: (appId: number) =>
    request<VantageOwnership>(`/api/vantage/ownership/${appId}`, {
      method: 'POST',
      body: '{}',
    }),
  /** The download URL for a run's self-contained HTML report. */
  vantageReportUrl: (appId: number, runId: string) =>
    `${CORE}/api/vantage/report?appId=${appId}&runId=${encodeURIComponent(runId)}`,
  /** Re-run the checks behind open findings and answer whether each fix holds. */
  vantageVerify: (appId: number, fingerprints?: string[], consent?: boolean) =>
    request<VantageVerifyResult>('/api/vantage/verify', {
      method: 'POST',
      body: JSON.stringify({ appId, fingerprints, consent }),
    }),
  vantageFindings: (appId: number, status?: string) =>
    request<VantageFindingRow[]>(
      `/api/vantage/findings?appId=${appId}${status ? `&status=${encodeURIComponent(status)}` : ''}`,
    ),
  vantageSetFindingStatus: (appId: number, id: number, status: VantageFindingRow['status'] | 'open') =>
    request<VantageFindingRow>(`/api/vantage/findings/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ appId, status }),
    }),
  vantageFixPreview: (appId: number, runId: string) =>
    request<{ fixes: VantageFix[] }>('/api/vantage/fix/preview', {
      method: 'POST',
      body: JSON.stringify({ appId, runId }),
    }),
  vantageFixApply: (appId: number, runId: string, opts?: { branch?: boolean }) =>
    request<VantageFixResult>('/api/vantage/fix/apply', {
      method: 'POST',
      body: JSON.stringify({ appId, runId, ...opts }),
    }),

  license: () => request<LicenseStatus>('/api/license'),
  // 422 means the token is expired, tampered with or malformed; the core's
  // {"error"} wording is shown verbatim so the user knows whether to renew or
  // re-paste. DELETE forgets the licence on this machine and answers Free.
  activateLicense: (token: string) =>
    request<LicenseStatus>('/api/license', {
      method: 'POST',
      body: JSON.stringify({ token }),
    }),
  deactivateLicense: () => request<LicenseStatus>('/api/license', { method: 'DELETE' }),
}

export function eventsURL(path = '/api/events') {
  return `${CORE}${path}`
}
