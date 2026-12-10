import { ArrowUpRight, Check, Minus } from 'lucide-react'
import type { ReactNode } from 'react'
import type { NightscopeHit } from '../../lib/api'
import { cn } from '../../lib/utils'
import type { RunLike, SourceCardData, SourceName } from '../../lib/nightscopeSources'
import { SOURCE_STATE_LABEL } from '../../lib/nightscopeSources'
import { Button } from '../ui/button'
import { Panel } from '../screen/Panel'
import { CanaryCard, LookalikeCard } from './HitCards'

/**
 * A sweep result is honest only when it names its coverage. Every state below
 * is derived from three facts — do marks exist, did a sweep run, and which mark
 * sources were actually searched — never from `hits.length` alone. App Store is
 * a lookalike lead source and never counts toward copy coverage.
 */
type Verdict =
  | 'loading'
  | 'marks-unknown'
  | 'no-marks'
  | 'running'
  | 'hits'
  | 'locked'
  | 'never-swept'
  | 'unwatched'
  | 'failed'
  | 'clean-full'
  | 'clean-partial'

type Action = { label: string; run: () => void }

function stamp(iso?: string) {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

function relative(iso?: string) {
  if (!iso) return ''
  const d = new Date(iso).getTime()
  if (Number.isNaN(d)) return ''
  const mins = Math.round((Date.now() - d) / 60000)
  if (mins < 1) return 'just now'
  if (mins < 60) return `${mins} min ago`
  const hours = Math.round(mins / 60)
  if (hours < 48) return `${hours} h ago`
  return `${Math.round(hours / 24)} d ago`
}

function joinWords(items: string[]) {
  if (items.length <= 1) return items[0] ?? ''
  if (items.length === 2) return `${items[0]} and ${items[1]}`
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`
}

/** Why a mark source was not searched, in the plainest word that fits. */
function skipReason(card: SourceCardData) {
  switch (card.state) {
    case 'off':
      return 'off'
    case 'needs-key':
      return 'needs a key'
    case 'needs-marks':
      return 'needs marks'
    case 'paused':
      return 'paused'
    case 'error':
      return 'failed'
    case 'locked':
      return 'needs a trial or licence'
    case 'unknown':
      return 'still loading'
    default:
      return 'not searched'
  }
}

function coverageText(cards: SourceCardData[]) {
  return cards.map((c) => `${c.label} (${skipReason(c)})`).join(', ')
}

function plural(n: number, one: string, many = `${one}s`) {
  return `${n} ${n === 1 ? one : many}`
}

/** A status word, never a coloured dot on its own. */
function CoverageRow({ card }: { card: SourceCardData }) {
  const on = card.state === 'watching'
  return (
    <li className="flex items-center justify-between gap-3 border-b border-seam/40 py-2 last:border-0">
      <span className="flex min-w-0 items-center gap-2">
        <span
          aria-hidden
          className={cn(
            'size-1.5 shrink-0 rounded-full',
            on ? 'bg-gold' : card.state === 'error' || card.state === 'needs-key' ? 'bg-amber' : 'bg-ash/60',
          )}
        />
        <span className="truncate text-[12px] text-ash">{card.label}</span>
      </span>
      <span className={cn('shrink-0 text-[11px]', on ? 'text-ivory' : 'text-ash-dim')}>
        {SOURCE_STATE_LABEL[card.state]}
      </span>
    </li>
  )
}

export function CopiesFound({
  cards,
  hits,
  marks,
  lastRun,
  running,
  loading,
  entitled,
  trialAvailable,
  nextSweep,
  opening,
  onOpenHit,
  onRun,
  onRefresh,
  onSetup,
  onOpenTripwire,
  onToggle,
  onStartTrial,
  onOpenOverclock,
  onShowLastSweep,
  onOpenSources,
}: {
  cards: SourceCardData[]
  /** Canary hits only; App Store lookalikes live in SimilarApps. */
  hits: NightscopeHit[]
  marks: number | null
  lastRun: RunLike | null
  running: boolean
  loading: boolean
  entitled: boolean
  trialAvailable: boolean
  nextSweep: string
  opening: number | null
  onOpenHit: (hit: NightscopeHit) => void
  onRun: () => void
  onRefresh: () => void
  onSetup: (kind: 'github' | 'brave') => void
  onOpenTripwire: () => void
  onToggle: (name: SourceName) => void
  onStartTrial: () => void
  onOpenOverclock: () => void
  onShowLastSweep: () => void
  onOpenSources: () => void
}) {
  const markCards = cards.filter((c) => c.kind === 'mark')
  const searched = markCards.filter((c) => c.lastSearched)
  const checked = searched.filter((c) => !c.error)
  const cleanFull = markCards.length > 0 && checked.length === markCards.length
  const searchedLabels = joinWords(checked.map((c) => c.label))
  // Everything the last sweep did not actually cover, whether it was off, kept
  // waiting for a key, or tried and failed.
  const notCovered = markCards.filter((c) => !(c.lastSearched && !c.error))
  const when = stamp(lastRun?.finished || lastRun?.started)
  const whenClause = when ? ` on ${when}` : ''

  let verdict: Verdict
  if (loading && !lastRun && marks === null) verdict = 'loading'
  else if (running) verdict = 'running'
  else if (hits.length > 0) verdict = 'hits'
  else if (marks === null) verdict = 'marks-unknown'
  else if (marks === 0) verdict = 'no-marks'
  else if (!entitled) verdict = 'locked'
  else if (!lastRun) verdict = 'never-swept'
  else if (cleanFull) verdict = 'clean-full'
  else if (checked.length > 0) verdict = 'clean-partial'
  else if (searched.length > 0) verdict = 'failed'
  else verdict = 'unwatched'

  // The one control that removes the real blocker, in priority order.
  const keyed = markCards.find((c) => c.state === 'needs-key')
  const off = markCards.find((c) => c.state === 'off')
  const paused = markCards.find((c) => c.state === 'paused')
  const fix: Action | null = keyed
    ? {
        label: keyed.setup === 'brave' ? 'Add Brave key' : 'Add GitHub token',
        run: () => onSetup(keyed.setup === 'brave' ? 'brave' : 'github'),
      }
    : off
      ? { label: `Turn on ${off.label}`, run: () => onToggle(off.name) }
      : paused
        ? { label: 'Check the radar service', run: onRun }
        : null

  const title = 'Copies found'
  const coverageChip =
    markCards.length === 0 ? 'no mark sources' : `${checked.length} of ${markCards.length} mark sources`
  const chipTone = hits.length > 0 ? 'ember' : cleanFull ? 'muted' : checked.length > 0 ? 'amber' : 'muted'

  let heading: string
  let body: ReactNode
  let action: Action | null = null

  switch (verdict) {
    case 'loading':
      heading = 'Reading the radar…'
      body = 'Checking which sources are watching and what the last sweep covered.'
      break
    case 'marks-unknown':
      heading = 'Mark coverage unknown'
      body = 'Sentinel could not read your Tripwire marks, so it cannot say whether a copy is being searched for. The list below still shows what was found earlier.'
      action = { label: 'Refresh', run: onRefresh }
      break
    case 'no-marks':
      heading = 'No marks to look for yet'
      body = 'Nightscope finds copies by searching for the marks Tripwire hides in your app. Plant a mark and it can start looking.'
      action = { label: 'Open Tripwire', run: onOpenTripwire }
      break
    case 'running':
      heading = 'Checking for copies…'
      body = `Searching ${plural(
        markCards.filter((c) => c.state === 'watching').length,
        'mark source',
      )} for your marks. A sweep of every source can take a few minutes.`
      break
    case 'locked':
      heading = 'Sweeps are paused'
      body = 'Your trial or licence is not active, so scheduled sweeps and Run now do nothing. Copies already found stay listed here.'
      action = trialAvailable
        ? { label: 'Start free trial', run: onStartTrial }
        : { label: 'Open Overclock', run: onOpenOverclock }
      break
    case 'never-swept':
      heading = 'Nothing checked yet'
      body = 'Your marks have not been searched for yet. The first sweep takes a few minutes; after that Nightscope checks on schedule.'
      action = { label: 'Run the first sweep', run: onRun }
      break
    case 'unwatched':
      heading = 'Your marks are not being checked'
      body = `None of the sources that look for a mark were searched. ${coverageText(
        notCovered,
      )}. A sweep right now can only look for similar names.`
      action = fix
      break
    case 'failed':
      heading = "The last sweep couldn't search"
      body = `Every mark source that ran failed, so no search completed. ${coverageText(
        notCovered,
      )}. Copies they would catch are unknown until a sweep finishes.`
      action = fix ?? { label: 'Try again', run: onRun }
      break
    case 'clean-full':
      heading = 'No copies found'
      body = `All ${plural(
        markCards.length,
        'mark source',
      )} were searched${whenClause}. Nothing carrying a mark showed up. Nightscope only sees public code and pages GitHub and Brave have indexed.`
      break
    case 'clean-partial':
      heading = 'No copies in the sources we checked'
      body = `${searchedLabels} ${checked.length === 1 ? 'was' : 'were'} searched${whenClause}. ${coverageText(
        notCovered,
      )} ${
        notCovered.length === 1 ? 'was' : 'were'
      } not searched, so copies they would catch are unknown.`
      action = fix
      break
    case 'hits':
    default:
      heading = `${plural(hits.length, 'copy', 'copies')} ${
        hits.length === 1 ? 'carries' : 'carry'
      } one of your marks`
      body = `${
        checked.length === 0
          ? 'These were stored before the last sweep.'
          : `${searchedLabels} ${checked.length === 1 ? 'was' : 'were'} searched${whenClause}.`
      }${
        notCovered.length > 0
          ? ` Not covered by that sweep: ${coverageText(notCovered)}.`
          : ''
      }`
      break
  }

  return (
    <Panel
      title={title}
      description="A public repository or page carrying one of your Tripwire marks."
      chip={coverageChip}
      chipTone={chipTone}
    >
      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_19rem] lg:gap-8">
        <div className="min-w-0">
          <h3
            className={cn(
              'text-[15px] font-semibold leading-snug',
              verdict === 'hits' ? 'text-ember' : 'text-ivory',
            )}
          >
            {heading}
          </h3>
          <p className="mt-1.5 max-w-[62ch] text-[13px] leading-[1.6] text-ash">{body}</p>

          {action && (
            <div className="mt-4 flex flex-wrap items-center gap-2">
              <Button variant="primary" size="sm" onClick={action.run} disabled={running}>
                {action.label}
              </Button>
              {verdict !== 'running' && (
                <button
                  type="button"
                  onClick={onOpenSources}
                  className="text-[12px] text-ash transition-colors hover:text-ivory"
                >
                  Where Nightscope looks
                </button>
              )}
            </div>
          )}

          {verdict === 'hits' && (
            <ul className="mt-5 space-y-3">
              {hits.map((h) => (
                <CanaryCard
                  key={h.id}
                  hit={h}
                  opening={opening === h.id}
                  onOpen={onOpenHit}
                />
              ))}
            </ul>
          )}
        </div>

        <aside
          aria-label="Mark source coverage"
          className="border-t border-seam/60 pt-4 lg:border-l lg:border-t-0 lg:pl-6 lg:pt-0"
        >
          <h3 className="text-[10px] uppercase tracking-[0.08em] text-ash-dim">
            What&apos;s being watched
          </h3>
          <ul className="mt-2">
            {markCards.map((card) => (
              <CoverageRow key={card.name} card={card} />
            ))}
          </ul>
          <dl className="mt-3 space-y-1 text-[11px] text-ash">
            <div className="flex items-baseline justify-between gap-3">
              <dt className="text-ash-dim">Last sweep</dt>
              <dd
                className="text-right text-ash"
                title={lastRun ? stamp(lastRun.finished || lastRun.started) : undefined}
              >
                {lastRun ? relative(lastRun.finished || lastRun.started) : 'never'}
              </dd>
            </div>
            <div className="flex items-baseline justify-between gap-3">
              <dt className="text-ash-dim">Schedule</dt>
              <dd className="text-right text-ash">{nextSweep}</dd>
            </div>
            <div className="flex items-baseline justify-between gap-3">
              <dt className="text-ash-dim">Marks</dt>
              <dd className="text-right text-ash">
                {marks === null ? 'unreadable' : marks === 0 ? 'none planted' : plural(marks, 'mark')}
              </dd>
            </div>
          </dl>
          <button
            type="button"
            onClick={onShowLastSweep}
            className="mt-3 inline-flex items-center gap-1 text-[11px] text-ash transition-colors hover:text-ivory"
          >
            Last sweep details
            <ArrowUpRight aria-hidden className="size-3" />
          </button>
        </aside>
      </div>
    </Panel>
  )
}

/** App Store lookalikes are leads, so they get their own honest card. */
export function SimilarApps({
  card,
  hits,
  appName,
  opening,
  onOpenHit,
  onToggle,
}: {
  card: SourceCardData
  hits: NightscopeHit[]
  appName: string
  opening: number | null
  onOpenHit: (hit: NightscopeHit) => void
  onToggle: (name: SourceName) => void
}) {
  const watching = card.state === 'watching'
  const chipTone = watching ? 'gold' : card.state === 'error' ? 'amber' : 'muted'

  let empty: string
  if (card.state === 'off') {
    empty = 'App Store lookalike search is off. Turn it on to compare names.'
  } else if (!watching) {
    empty = card.reason
  } else if (card.lastSearched === false) {
    empty = 'The App Store was not checked in the last sweep.'
  } else if (card.lastSearched === undefined) {
    empty = 'No App Store check has run yet.'
  } else {
    empty = 'No similar names in the last App Store check.'
  }

  return (
    <Panel
      title="Similar apps"
      description="App Store listings with a name close to yours. A lead to open in Lineup, not proof of copying."
      chip={SOURCE_STATE_LABEL[card.state]}
      chipTone={chipTone}
    >
      {hits.length > 0 ? (
        <ul className="grid gap-4 md:grid-cols-2">
          {hits.map((h) => (
            <LookalikeCard
              key={h.id}
              hit={h}
              appName={appName}
              opening={opening === h.id}
              onOpen={onOpenHit}
            />
          ))}
        </ul>
      ) : (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="max-w-[62ch] text-[13px] leading-[1.55] text-ash">{empty}</p>
          {card.state === 'off' && (
            <Button variant="secondary" size="sm" onClick={() => onToggle('itunes')}>
              Turn on App Store
            </Button>
          )}
        </div>
      )}
      {hits.length > 0 && card.lastSearched === false && (
        <p className="mt-3 flex items-center gap-1.5 text-[11px] text-ash-dim">
          <Minus aria-hidden className="size-3" />
          These listings come from an earlier App Store check, not the last sweep.
        </p>
      )}
      {hits.length > 0 && watching && (
        <p className="mt-3 flex items-center gap-1.5 text-[11px] text-ash-dim">
          <Check aria-hidden className="size-3 text-gold" />
          Names only. None of these listings has been checked for a mark.
        </p>
      )}
    </Panel>
  )
}
