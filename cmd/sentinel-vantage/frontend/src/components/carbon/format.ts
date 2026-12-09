import type {
  CarbonBand,
  CarbonCounts,
  CarbonGate,
  CarbonLeak,
  CarbonProfile,
} from '../../lib/api'

/** The band in words. The screen never invents a fifth one. */
export function bandLabel(band: CarbonBand | '' | undefined): string {
  switch (band) {
    case 'low':
      return 'Low'
    case 'moderate':
      return 'Moderate'
    case 'high':
      return 'High'
    case 'very_high':
      return 'Very high'
    default:
      return 'Not measured'
  }
}

/**
 * Gold intensity, not red: exposure is a price a copier pays, not an attack.
 * Higher exposure reads brighter. Every string is whole so Tailwind emits it.
 */
export function bandTone(band: CarbonBand | '' | undefined): string {
  switch (band) {
    case 'low':
      return 'text-gold/80'
    case 'moderate':
      return 'text-gold/90'
    case 'high':
      return 'text-gold'
    case 'very_high':
      return 'text-gold-bright'
    default:
      return 'text-ash'
  }
}

export function percent(value: number): string {
  if (!Number.isFinite(value) || value < 0) return '—'
  return `${Math.round(value)}%`
}

export type ComponentRow = {
  key: 'logic' | 'names' | 'text'
  label: string
  /** 0-100, lower is better. */
  value: number
  /** The raw n, so a percentage never stands alone. */
  n: string
  /** Short form for the results panel. */
  short: string
}

/** The three measured components, each with its own n. */
export function componentRows(counts: CarbonCounts, components: { logic: number; names: number; text: number }): ComponentRow[] {
  const plural = (n: number, one: string, many: string) => (n === 1 ? one : many)
  return [
    {
      key: 'logic',
      label: 'Your logic',
      value: components.logic,
      n:
        counts.logicTotal > 0
          ? `${counts.logicShipped} of ${counts.logicTotal} ${plural(counts.logicTotal, 'function ships', 'functions ship')} to the browser`
          : 'No crown-jewel functions found',
      short: `${counts.logicShipped}/${counts.logicTotal} functions`,
    },
    {
      key: 'names',
      label: 'Names',
      value: components.names,
      n:
        counts.namesTotal > 0
          ? `${counts.namesFound} of ${counts.namesTotal} ${plural(counts.namesTotal, 'name is', 'names are')} readable`
          : 'No sensitive names found',
      short: `${counts.namesFound}/${counts.namesTotal} names`,
    },
    {
      key: 'text',
      label: 'Text',
      value: components.text,
      n:
        counts.textTotal > 0
          ? `${counts.textFound} of ${counts.textTotal} business ${plural(counts.textTotal, 'string is', 'strings are')} readable`
          : 'No business strings found',
      short: `${counts.textFound}/${counts.textTotal} strings`,
    },
  ]
}

/** One plain sentence for a leak. The file is a tooltip, not the headline. */
export function leakSentence(leak: CarbonLeak): string {
  switch (leak.kind) {
    case 'sourcemap':
      return 'Source maps are public'
    case 'secret':
      return 'A key ships in your bundle'
    case 'debug':
      return 'Debug information ships'
    default:
      return leak.detail || 'A blueprint ships with your app'
  }
}

export function strengthLabel(strength: string): string {
  switch (strength) {
    case 'high':
      return 'High protection'
    case 'medium':
      return 'Medium protection'
    case 'low':
      return 'Low protection'
    default:
      return 'Protection'
  }
}

export function riskLabel(risk: string): string {
  switch (risk) {
    case 'high':
      return 'High risk'
    case 'medium':
      return 'Medium risk'
    case 'low':
      return 'Low risk'
    default:
      return 'Risk'
  }
}

export type StatusChip = { label: string; className: string; dot: string }

/**
 * Item status from either the stored plan or a verify verdict. `cannot_verify`
 * means Sentinel changed the app but cannot prove the effect (auth, rate
 * limits, packaging); it is neither a pass nor a failure, so the chip stays
 * ash/gold and says what the user has to do.
 */
export function statusChip(status: string): StatusChip {
  switch (status) {
    case 'planned':
      return { label: 'Planned', className: 'border-seam text-ash', dot: 'bg-ash/50' }
    case 'verified':
    case 'closed':
      return { label: 'Verified', className: 'border-verdigris/40 text-verdigris', dot: 'bg-verdigris' }
    case 'broke_app':
      return { label: 'Broke your app', className: 'border-ember/50 text-ember', dot: 'bg-ember' }
    case 'still_open':
      return { label: 'Not done yet', className: 'border-amber/40 text-amber', dot: 'bg-amber' }
    case 'cannot_verify':
      return { label: 'Changed — review it', className: 'border-gold/30 text-ash', dot: 'bg-gold/60' }
    case 'skipped':
      return { label: 'Skipped', className: 'border-seam text-ash', dot: 'bg-ash/60' }
    default:
      return { label: 'Not applied yet', className: 'border-seam text-ash', dot: 'bg-ash/50' }
  }
}

export function gateLabel(name: string): string {
  switch (name) {
    case 'build':
      return 'Build'
    case 'tests':
      return 'Tests'
    case 'smoke':
      return 'Screens'
    case 'package':
      return 'Package'
    default:
      return name
  }
}

export type GateWord = { label: string; className: string; icon: 'pass' | 'fail' | 'none' }

/** A gate is only "passed" when it actually ran; skipped is its own word. */
export function gateWord(gate: CarbonGate): GateWord {
  switch (gate.status) {
    case 'pass':
      return { label: 'Passed', className: 'text-verdigris', icon: 'pass' }
    case 'fail':
      return { label: 'Failed', className: 'text-ember', icon: 'fail' }
    case 'skipped':
      return { label: 'Not run', className: 'text-ash', icon: 'none' }
    case 'not_checked':
      return { label: 'Not checked', className: 'text-ash', icon: 'none' }
    default:
      return { label: 'Unknown', className: 'text-ash', icon: 'none' }
  }
}

/** The count a gate measured, when it has one. */
export function gateCount(gate: CarbonGate): string | null {
  if (gate.name === 'tests' && typeof gate.total === 'number' && gate.total > 0) {
    return `${gate.passed ?? 0}/${gate.total} tests`
  }
  if (gate.name === 'smoke' && typeof gate.total === 'number' && gate.total > 0) {
    return `${gate.passed ?? 0}/${gate.total} screens`
  }
  return null
}

/**
 * The second line under a gate. A passing test row already shows "48/48 tests"
 * on the first line, so the core's identical sentence is not repeated; a
 * failure keeps every word it gave.
 */
export function gateNote(gate: CarbonGate): string {
  const detail = gate.detail.trim()
  if (!detail) {
    if (gate.name === 'package' && gate.status === 'not_checked') return 'Packaged desktop apps are not checked yet'
    return ''
  }
  if (gate.status !== 'fail' && gate.name === 'tests' && /^\d+ of \d+ tests? passed\.?$/i.test(detail)) {
    return ''
  }
  return detail
}

/** The core's job error, in a plain sentence, with the raw line kept for the curious. */
export function jobProblem(raw: string): { message: string; detail: string } {
  const said = raw.trim()
  const detail = said.replace(/^carbon:\s*/i, '')
  if (/no source folder|has no folder/i.test(said)) {
    return { message: 'This app has no source folder to read.', detail }
  }
  if (/permission denied/i.test(said)) {
    return { message: 'Sentinel is not allowed to read the app’s folder.', detail }
  }
  if (/folder.*(cannot be read|not an existing directory)|no such file|does not exist/i.test(said)) {
    return {
      message: 'Sentinel could not read the app’s folder. Check that it still exists on this machine.',
      detail,
    }
  }
  return { message: 'The run stopped before it finished.', detail }
}

/** Signed change, with a real minus sign so it lines up with the plus. */
export function deltaMB(before: number, after: number): string {
  const d = (after - before) / 1_000_000
  if (Math.abs(d) < 0.05) return 'no change'
  const sign = d > 0 ? '+' : '−'
  return `${sign}${Math.abs(d).toFixed(1)} MB`
}

export function deltaSeconds(before: number, after: number): string {
  const d = after - before
  if (Math.abs(d) < 0.05) return 'no change'
  const sign = d > 0 ? '+' : '−'
  return `${sign}${Math.abs(d).toFixed(1)}s`
}

/* ---------------------------------------------------------------------------
 * Who did what, in the user's words.
 * ------------------------------------------------------------------------ */

const AGENT_NAMES: Record<string, string> = {
  claude: 'Claude Code',
  codex: 'Codex',
  opencode: 'opencode',
}

/** "claude" → "Claude Code". An unknown id is shown as itself, never blank. */
export function agentName(id: string | undefined): string {
  if (!id) return 'an agent'
  return AGENT_NAMES[id] ?? id
}

/**
 * The "Detected" line as human labels, deduped: framework, then server, then
 * desktop. "Vite web app · Go server", never "go, web, ts, go". A project with
 * nothing structured falls back to its language names, still one label each.
 */
export function detectedParts(profile: CarbonProfile | undefined): string[] {
  if (!profile) return []
  const parts: { key: string; label: string }[] = []
  const push = (key: string, label: string) => {
    if (!label || parts.some((p) => p.key === key)) return
    parts.push({ key, label })
  }

  const framework = profile.framework ?? ''
  const web: Record<string, string> = {
    vite: 'Vite web app',
    next: 'Next.js web app',
    cra: 'React web app',
    astro: 'Astro site',
    sveltekit: 'SvelteKit web app',
    static: 'Static site',
  }
  const server: Record<string, { key: string; label: string }> = {
    'go-mux': { key: 'go', label: 'Go server' },
    express: { key: 'node', label: 'Express server' },
  }
  const desktop: Record<string, string> = {
    electron: 'Electron desktop app',
    tauri: 'Tauri desktop app',
    wails: 'Wails desktop app',
  }
  const backend: Record<string, { key: string; label: string }> = {
    go: { key: 'go', label: 'Go app' },
    node: { key: 'node', label: 'Node app' },
  }
  const languages: Record<string, string> = {
    ts: 'TypeScript',
    js: 'JavaScript',
    go: 'Go',
    rust: 'Rust',
    python: 'Python',
    csharp: 'C#',
    java: 'Java',
    kotlin: 'Kotlin',
    dart: 'Dart',
  }

  if (web[framework]) push('web', web[framework])
  const served = server[profile.server ?? '']
  if (served) push(served.key, served.label)
  if (desktop[profile.desktop ?? '']) push(profile.desktop ?? '', desktop[profile.desktop ?? ''])
  const app = backend[framework]
  if (app) push(app.key, app.label)

  if (parts.length === 0) {
    for (const lang of profile.languages ?? []) {
      if (languages[lang]) push(lang, languages[lang])
    }
  }

  return parts.slice(0, 4).map((p) => p.label)
}
