import type {
  NightscopeHit,
  NightscopeRun,
  NightscopeSettings,
  NightscopeSourceStatus,
  NightscopeStatus,
} from './api'

export type SourceName = 'github' | 'github-repos' | 'itunes' | 'web'
export type SourceSetup = 'github' | 'brave' | null

export type SourceState =
  | 'watching'
  | 'needs-key'
  | 'needs-folder'
  | 'needs-marks'
  | 'locked'
  | 'paused'
  | 'off'
  | 'error'
  | 'unknown'

export type SourceSpec = {
  name: SourceName
  label: string
  /** What the source searches, in one sentence. */
  searches: string
  /** What a hit means: evidence of a copy, or a lead to check. */
  finds: string
  /** The card's one-line setup note when everything is ready. */
  note: string
  setup: SourceSetup
  needsFolder: boolean
  needsMarks: boolean
}

/** A run's stored status. RunResult has the same fields, so either one fits. */
export type RunLike = Pick<
  NightscopeRun,
  'status' | 'started' | 'finished' | 'newHits' | 'totalHits' | 'sources'
>

export const SOURCE_SPECS: SourceSpec[] = [
  {
    name: 'github',
    label: 'GitHub code',
    searches:
      'Public source code that carries one of your Tripwire marks.',
    finds: 'A mark in someone else’s code is evidence they copied you.',
    note: 'Searches every indexed public repository.',
    setup: 'github',
    needsFolder: true,
    needsMarks: true,
  },
  {
    name: 'github-repos',
    label: 'GitHub repositories',
    searches:
      'Repositories named like your app, and forks of repos you watch, scanned file by file for your marks.',
    finds: 'Catches copies the code index has not covered yet.',
    note: 'Scans up to 10 repositories per sweep.',
    setup: 'github',
    needsFolder: true,
    needsMarks: true,
  },
  {
    name: 'itunes',
    label: 'App Store',
    searches: 'Apps whose names are close to yours.',
    finds: 'A lookalike is a lead, not proof; open it in Lineup to compare.',
    note: 'No account needed. Data from Apple’s iTunes Search API.',
    setup: null,
    needsFolder: false,
    needsMarks: false,
  },
  {
    name: 'web',
    label: 'Web pages',
    searches: 'Public pages that carry one of your Tripwire marks.',
    finds: 'A mark on a public page is evidence it travelled.',
    note: 'Optional. Brave Search API, about $5 of monthly credit.',
    setup: 'brave',
    needsFolder: true,
    needsMarks: true,
  },
]

/** A source's card state plus the numbers the card shows. */
export type SourceCardData = SourceSpec & {
  enabled: boolean
  state: SourceState
  /** Plain-language reason for the state, shown under the card. */
  reason: string
  /** Hits this source found in the last sweep. Undefined when it did not run. */
  lastHits?: number
  /** Everything the store has found from this source, for this app. */
  totalHits: number
  error?: string
  /** True when the scheduler is reachable; false means paused. */
  schedulerOnline: boolean
}

/**
 * Merge the four static source definitions with the stored settings, the live
 * Nucleus status and the last run. The old screen did
 * `remote?.sources ?? lastRun?.sources`, which lost disabled sources and read a
 * historical run as if it were live. A card must always exist, and its state
 * must say which fact is current.
 */
export function sourceCards({
  settings,
  remote,
  lastRun,
  hits,
  hasFolder,
  marks,
  schedulerOnline,
  appName,
}: {
  settings: NightscopeSettings | null
  remote: NightscopeStatus | null
  lastRun: RunLike | null
  hits: NightscopeHit[]
  hasFolder: boolean
  marks: number | null
  schedulerOnline: boolean
  appName: string
}): SourceCardData[] {
  const live = (name: SourceName): NightscopeSourceStatus | undefined =>
    remote?.sources.find((s) => s.name === name)
  const ran = (name: SourceName): NightscopeSourceStatus | undefined =>
    lastRun?.sources.find((s) => s.name === name)

  return SOURCE_SPECS.map((spec) => {
    const enabled = settings ? settings.sources.includes(spec.name) : true
    const liveStatus = live(spec.name)
    const runStatus = ran(spec.name)
    const totalHits = hits.filter((h) => h.source === spec.name).length

    let state: SourceState = 'watching'
    let reason = spec.note
    if (!settings) {
      state = 'unknown'
      reason = 'Reading Nightscope settings…'
    } else if (!enabled) {
      state = 'off'
      reason = 'Off. Turn it on when you want this source searched.'
    } else if (spec.setup === 'github' && !settings.hasGitHubToken) {
      state = 'needs-key'
      reason = 'Add a GitHub token to search public code.'
    } else if (spec.setup === 'brave' && !settings.hasBraveKey) {
      state = 'needs-key'
      reason = 'Add a Brave Search key to search the web.'
    } else if (spec.needsFolder && !hasFolder) {
      state = 'needs-folder'
      reason = `Add a source folder to ${appName} so Tripwire can plant marks.`
    } else if (spec.needsMarks && marks === 0) {
      state = 'needs-marks'
      reason = 'Plant Tripwire marks first; they are what Nightscope searches for.'
    } else if (!settings.entitled) {
      state = 'locked'
      reason = 'Start the free trial or activate an Overclock licence to run sweeps.'
    } else if (!schedulerOnline) {
      state = 'paused'
      reason = 'The radar service is not running. Run now will try to start it.'
    } else if (liveStatus?.error || runStatus?.error) {
      state = 'error'
      reason = 'The last search failed. Open the detail for the reason.'
    } else if (liveStatus && !liveStatus.enabled) {
      // Nucleus can report a source unavailable even when the stored flags look
      // ready (an expired key, a scope change). Keep its reason, in plain form.
      state = 'needs-key'
      reason = liveStatus.reason || 'This source needs attention.'
    }

    return {
      ...spec,
      enabled,
      state,
      reason,
      lastHits: runStatus?.hits,
      totalHits,
      error: liveStatus?.error || runStatus?.error,
      schedulerOnline,
    }
  })
}
