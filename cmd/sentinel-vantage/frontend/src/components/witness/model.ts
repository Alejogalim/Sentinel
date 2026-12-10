import { CoreError, type VerifyResult, type WitnessView } from '../../lib/api'

export type Problem = { message: string; hint: string; unavailable: boolean }

export type CheckRecord = { result: VerifyResult; at: string }

export type Version = {
  key: string
  views: WitnessView[]
  first: WitnessView
  latest: WitnessView
  proof: WitnessView
}

export type ProofStatus = {
  kind: 'verified' | 'warning' | 'recorded' | 'incomplete' | 'problem'
  label: string
  tone: 'verdigris' | 'ash' | 'amber' | 'ember'
}

export const FILES_SHOWN = 100
export const CHANGED_SHOWN = 20

/**
 * The core answers {"error": "..."}, which lib/api turns into a CoreError. A
 * core built before the Witness routes is a normal state while the Go side
 * lands, so 404/501 becomes a sentence instead of an error page.
 */
export function readProblem(e: unknown): Problem {
  if (e instanceof CoreError) {
    const said = e.message.trim()
    if (e.status === 404 && /app not found/i.test(said)) {
      return {
        message: 'That app is no longer in Sentinel.',
        hint: 'Add it again from Apps before recording a version.',
        unavailable: false,
      }
    }
    if (e.status === 404 || e.status === 501) {
      return {
        message: 'This core build has no Witness routes yet.',
        hint: 'Witness starts working once the Go side ships its routes.',
        unavailable: true,
      }
    }
    return {
      message: said || `The core answered ${e.status}.`,
      hint: 'Try again; if it keeps failing, the core log on :7710 has the reason.',
      unavailable: false,
    }
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return {
    message: said || 'The core did not answer.',
    hint: 'Witness reads the store through the core on :7710. Start it with make dev and try again.',
    unavailable: false,
  }
}

/** Local, human date for the places where the exact zone is not the point. */
export function stamp(iso?: string) {
  if (!iso) return 'never'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

/** The timestamp authority's time. UTC and seconds, because this is evidence. */
export function stampUTC(iso?: string) {
  if (!iso) return 'not recorded'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return `${d.toLocaleString('en-GB', {
    dateStyle: 'medium',
    timeStyle: 'medium',
    timeZone: 'UTC',
  })} UTC`
}

export function stampDateUTC(iso?: string) {
  if (!iso) return 'not recorded'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('en-GB', { dateStyle: 'medium', timeZone: 'UTC' })
}

export function stampTimeUTC(iso?: string) {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  return `${d.toLocaleString('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
    timeZone: 'UTC',
  })} UTC`
}

/** A digest at a glance: the start and the end are what people compare. */
export function shortDigest(value?: string) {
  if (!value) return 'No fingerprint recorded'
  return value.length > 16 ? `${value.slice(0, 8)}…${value.slice(-4)}` : value
}

/** Four-character groups for the full value; copy strips the spaces. */
export function groupedDigest(value?: string) {
  if (!value) return 'No fingerprint recorded'
  return value.replace(/(.{4})/g, '$1 ').trim()
}

export function slug(value: string) {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'proof'
}

export function proofFileName(v: WitnessView) {
  return `${slug(v.subjectName || 'proof')}-${v.created.slice(0, 10)}.witness.json`
}

export function authorityName(url?: string) {
  if (!url) return 'No timestamp authority'
  if (/freetsa\.org/i.test(url)) return 'FreeTSA'
  if (/digicert/i.test(url)) return 'DigiCert'
  if (/sectigo/i.test(url)) return 'Sectigo'
  try {
    return new URL(url).hostname
  } catch {
    return url
  }
}

export function plural(n: number, word: string) {
  return `${n} ${word}${n === 1 ? '' : 's'}`
}

export function oldestFirst(a: WitnessView, b: WitnessView) {
  const at = Date.parse(a.created)
  const bt = Date.parse(b.created)
  if (Number.isNaN(at) || Number.isNaN(bt)) return a.id - b.id
  return at - bt || a.id - b.id
}

export function newestFirst(a: WitnessView, b: WitnessView) {
  return oldestFirst(b, a)
}

/**
 * Group recordings into versions by the content fingerprint. The proof digest
 * deliberately covers the recording time, so two recordings of the same files
 * have different proof digests; contentDigest is the stable one.
 */
export function makeVersions(bundles: WitnessView[]): Version[] {
  const groups = new Map<string, WitnessView[]>()
  for (const b of bundles) {
    const key = b.contentDigest || b.digest || `id:${b.id}`
    const list = groups.get(key)
    if (list) list.push(b)
    else groups.set(key, [b])
  }
  return [...groups.entries()]
    .map(([key, views]) => {
      const sorted = [...views].sort(oldestFirst)
      const first = sorted[0]
      const latest = sorted[sorted.length - 1]
      // The proof shown for a version is its newest complete recording. The
      // earliest date is kept separately: a version may have an incomplete
      // first recording and a complete later one, and a check must target the
      // recording whose proof the screen actually quotes.
      const complete = sorted.filter((v) => v.tsa && v.rekor)
      const proof = complete.length > 0 ? complete[complete.length - 1] : latest
      return { key, views: sorted, first, latest, proof }
    })
    .sort((a, b) => newestFirst(a.latest, b.latest))
}

export function statusOf(version: Version, check?: CheckRecord): ProofStatus {
  if (!version.proof.tsa || !version.proof.rekor) {
    return { kind: 'incomplete', label: 'Incomplete', tone: 'amber' }
  }
  if (!check) return { kind: 'recorded', label: 'Recorded', tone: 'ash' }
  const r = check.result
  if (r.ok && r.digest && r.tsa && r.rekor) {
    if ((r.problems?.length ?? 0) > 0) {
      const n = r.problems?.length ?? 0
      return {
        kind: 'warning',
        label: `Verified · ${plural(n, 'note')}`,
        tone: 'amber',
      }
    }
    return { kind: 'verified', label: 'Verified', tone: 'verdigris' }
  }
  return { kind: 'problem', label: 'Check failed', tone: 'amber' }
}

export function changedCount(check?: CheckRecord) {
  if (!check?.result.subjectChecked || check.result.matchesCurrent) return 0
  return check.result.changed?.length ?? 0
}

export function sizeLabel(b: WitnessView) {
  return b.kind === 'url' ? 'live page' : plural(b.fileCount, 'file')
}

/**
 * The first recording of this version that carries a signed time. This is the
 * precedence claim; the proof dialog may cite a newer complete recording.
 */
export function firstStamped(version: Version) {
  return version.views.find((v) => v.tsa && v.tsaGenTime) ?? version.first
}

/** Any recording of this version was made under the pre-v2 digest rule. */
export function legacyOf(version: Version) {
  return version.views.some((v) => v.legacy)
}

/** The public log's human handle: its index, not the 64-character UUID. */
export function rekorLabel(v: WitnessView) {
  if (!v.rekor) return 'No log entry'
  if (v.rekorIndex !== undefined) {
    return `Rekor · entry #${v.rekorIndex.toLocaleString('en-GB')}`
  }
  return 'Rekor · entry recorded'
}

/** A comparison error in the words a person can act on. */
export function compareReason(error?: string) {
  if (!error) return 'the app is unavailable'
  if (/503|service unavailable|refused|timed? ?out|no such host|connection/i.test(error)) {
    return "the page isn't answering"
  }
  if (/no local source|root|folder|path/i.test(error)) {
    return "the folder isn't here"
  }
  return error
}

export function verifyCommand(v: WitnessView) {
  return `sentinel-vantage witness verify ${proofFileName(v)} --self`
}
