/** Wording and formatting shared by the Lineup screens. */
import { CoreError, type LineupCaseSource, type LineupCaseStatus, type LineupStrength, type LineupStep, type LineupSuspect } from '../../lib/api'

export type Tone = 'gold' | 'ash' | 'ember' | 'verdigris' | 'amber'

/** The one place a strength becomes a word and a colour. Ember is proof only. */
export function strengthWord(strength?: LineupStrength): { label: string; tone: Tone } {
  switch (strength) {
    case 'proof':
      return { label: 'Proof', tone: 'ember' }
    case 'strong':
      return { label: 'Strong', tone: 'gold' }
    case 'support':
      return { label: 'Some likeness', tone: 'amber' }
    case 'not_enough':
      return { label: 'Not enough', tone: 'ash' }
    case 'not_looked_for':
      return { label: 'Not looked for', tone: 'ash' }
    default:
      return { label: 'No comparison yet', tone: 'ash' }
  }
}

/** One sentence for the verdict headline when the core gave no `why` of its own. */
export function strengthSentence(strength?: LineupStrength): string {
  switch (strength) {
    case 'proof':
      return 'Your mark travelled into their copy.'
    case 'strong':
      return 'Their copy matches yours in a way copying explains.'
    case 'support':
      return 'There is some likeness, but nothing that ties their copy to yours.'
    case 'not_enough':
      return 'Nothing in their copy points back to your app.'
    case 'not_looked_for':
      return 'Nothing could be checked: no marks to search for and no screen to compare.'
    default:
      return 'Not compared yet.'
  }
}

const PROVIDER_NAMES: Record<string, string> = {
  vercel: 'Vercel',
  netlify: 'Netlify',
  cloudflare: 'Cloudflare',
  aws: 'Amazon Web Services',
  github_pages: 'GitHub Pages',
  github_repo: 'GitHub',
  fly: 'Fly.io',
  render: 'Render',
  heroku: 'Heroku',
  unknown: 'Unknown host',
}

/** "vercel" -> "Vercel"; a slug the core did not name keeps its own spelling. */
export function providerName(provider: string): string {
  return PROVIDER_NAMES[provider.trim().toLowerCase()] ?? provider
}

export const STATUS_LABELS: Record<LineupCaseStatus, string> = {
  open: 'Open',
  notice_ready: 'Notice ready',
  notice_sent: 'Notice sent',
  resolved: 'Resolved',
  dismissed: 'Dismissed',
}

export const SOURCE_LABELS: Record<LineupCaseSource, string> = {
  manual: 'Added here',
  nightscope: 'Nightscope',
  perimeter: 'Perimeter session',
  agent: 'Your agent',
}

/** A suspect in one line: an address, a repo, a folder, or what is still missing. */
export function suspectLabel(suspect: LineupSuspect): string {
  if (suspect.repo) return suspect.repo.replace(/^https?:\/\/(www\.)?github\.com\//i, '').replace(/\.git$/, '')
  if (suspect.url) return suspect.url
  if (suspect.root) return suspect.root
  return 'no address yet'
}

/** Where their copy is, split so a long path can be shortened by the caller. */
export function suspectKind(suspect: LineupSuspect): string {
  if (suspect.repo) return 'GitHub repo'
  if (suspect.url && suspect.root) return 'folder, served at an address'
  if (suspect.root) return 'folder'
  if (suspect.url) return 'address'
  return 'no address'
}

/** Long paths and URLs keep their tail, which is what tells them apart. */
export function shortPath(path: string, keep = 56): string {
  if (path.length <= keep) return path
  return `…${path.slice(-(keep - 1))}`
}

/**
 * The one input on the desk reads three things. What it understood is said
 * under the field, so a URL is never silently treated as a folder.
 */
export type ReadSuspect =
  | { ok: true; suspect: LineupSuspect; understood: string }
  | { ok: false; error: string }

const GITHUB_URL = /^(?:https?:\/\/)?(?:www\.)?github\.com\/([^/\s]+)\/([^/\s#?]+)/i
const GITHUB_SSH = /^git@github\.com:([^/\s]+)\/([^/\s#?]+)/i

export function readSuspect(raw: string): ReadSuspect {
  const value = raw.trim()
  if (!value) return { ok: false, error: 'Paste an address or a GitHub repo, or choose a folder.' }

  const ssh = GITHUB_SSH.exec(value)
  const repo = ssh ?? GITHUB_URL.exec(value)
  if (repo) {
    const owner = repo[1]
    const name = repo[2].replace(/\.git$/, '')
    // A deep link still means the repo: its branch layout is the clone's job.
    return {
      ok: true,
      suspect: { repo: `https://github.com/${owner}/${name}` },
      understood: `GitHub repo ${owner}/${name} — cloned shallow, then read for marks; no screens are compared.`,
    }
  }

  if (/^(https?:\/\/)?(www\.)?github\.com\/[^/\s]+\/?$/i.test(value)) {
    return {
      ok: false,
      error: 'That GitHub link is a profile, not a repository. Paste the repository URL.',
    }
  }

  if (/^https?:\/\//i.test(value)) {
    return {
      ok: true,
      suspect: { url: value },
      understood: 'Address — both apps are captured in a browser and compared screen by screen.',
    }
  }

  return {
    ok: true,
    suspect: { root: value },
    understood: 'Folder — read on disk for marks and text, with no screens compared. Paste their address instead to compare screens.',
  }
}

/** A mark value with its middle hidden, so a screenshot of the screen proves nothing. */
export function maskValue(value: string): string {
  const v = value.trim()
  if (v.length <= 6) return v
  const head = v.slice(0, Math.min(4, Math.floor(v.length / 3)))
  const tail = v.slice(-Math.min(4, Math.floor(v.length / 3)))
  return `${head}…${tail}`
}

/** One word per screen pair. The number stays in the details disclosure. */
export function stepWord(step: LineupStep): { word: string; tone: Tone } {
  const status = step.status ?? ''
  const d = step.phashDistance
  if (status === 'capture_error') return { word: "couldn't capture", tone: 'ash' }
  if (status === 'missing_control' || !step.suspectShot) {
    return { word: 'missing on their side', tone: 'ash' }
  }
  if (!step.originalShot || !Number.isFinite(d) || d >= 64) return { word: "couldn't capture", tone: 'ash' }
  if (d <= 8) return { word: 'near-identical', tone: 'gold' }
  if (d <= 12) return { word: 'similar', tone: 'amber' }
  if (d < 32) return { word: 'different', tone: 'ash' }
  return { word: 'unrelated', tone: 'ash' }
}

/** The screenshot comparison only counts when both shots exist and the core says so. */
export function comparable(step: LineupStep): boolean {
  if (typeof step.comparable === 'boolean') return step.comparable
  const status = step.status ?? ''
  return (status === 'ok' || status === '') && !!step.originalShot && !!step.suspectShot && step.phashDistance < 64
}

/** A plain sentence for an error the core answered, including the licence gate. */
export type LineupProblem = {
  message: string
  hint?: string
  /** The core says this core build predates the Lineup routes. */
  unavailable?: boolean
  /** 402: the feature is behind the licence. */
  locked?: boolean
}

export function readProblem(e: unknown): LineupProblem {
  if (e instanceof CoreError) {
    const body = (e.body && typeof e.body === 'object' ? e.body : {}) as {
      error?: unknown
      plan?: unknown
      unlock?: unknown
      next?: unknown
    }
    const said = typeof body.error === 'string' ? body.error.trim() : e.message.trim()
    if (e.status === 402) {
      return {
        message: said || 'Lineup is part of Overclock.',
        hint:
          (typeof body.unlock === 'string' && body.unlock.trim()) ||
          'Unlock it in Settings → Overclock. Comparing runs on this machine; nothing is uploaded.',
        locked: true,
      }
    }
    if (e.status === 409) {
      const next = Array.isArray(body.next) ? body.next.filter((n) => typeof n === 'string') : []
      return {
        message: said || 'There is not enough proof to draft a notice yet.',
        hint: /provider/i.test(said)
          ? 'Add an AI provider in Settings → AI, or compare without the judge.'
          : /consent/i.test(said)
            ? 'Turn on cloud consent in Settings → AI, or compare without the judge.'
            : next.slice(0, 2).join(' '),
      }
    }
    if (e.status === 404 || e.status === 501) {
      const looksMissing = !said || /^(404 )?(page )?not found$/i.test(said)
      if (looksMissing) {
        return {
          message: 'This core build has no Lineup routes yet.',
          hint: 'Restart Sentinel (make stop, then make dev) and the screen fills in.',
          unavailable: true,
        }
      }
    }
    if (/no url to capture/i.test(said)) {
      return {
        message: 'The original has no live address to capture.',
        hint: 'Add the app’s address in Apps, or compare the copy as a folder or a repo. Nothing was uploaded.',
      }
    }
    if (/same.+origin|itself/i.test(said)) {
      return {
        message: 'That is the original itself.',
        hint: 'Compare the copy’s own address, not the app you are protecting.',
      }
    }
    return { message: said || `The core answered ${e.status}.` }
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return { message: said || 'The core did not answer.' }
}

/** "1 h 18 m" between two real timestamps, or '' when it cannot be read. */
export function between(from: string, to: string): string {
  const a = new Date(from).getTime()
  const b = new Date(to).getTime()
  if (!Number.isFinite(a) || !Number.isFinite(b) || b <= a) return ''
  const mins = Math.round((b - a) / 60000)
  if (mins < 1) return 'less than a minute'
  const h = Math.floor(mins / 60)
  const m = mins % 60
  if (h === 0) return `${m} min`
  return m === 0 ? `${h} h` : `${h} h ${m} min`
}

/** Saves a blob the core built; the name is the caller's, never invented content. */
export function saveBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = name
  document.body.appendChild(a)
  a.click()
  a.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
