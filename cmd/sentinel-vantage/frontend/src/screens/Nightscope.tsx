import { useCallback, useEffect, useRef, useState } from 'react'
import { ChevronDown, Clock, Play, RefreshCw } from 'lucide-react'
import {
  api,
  CoreError,
  type Canary,
  type NightscopeHit,
  type NightscopeRun,
  type NightscopeRunResult,
  type NightscopeSettings,
  type NightscopeStatus,
} from '../lib/api'
import { useAppSelection } from '../lib/appSelection'
import { cn } from '../lib/utils'
import type { AppView } from '../lib/useApps'
import type { CoreStatus } from '../lib/useCore'
import { sourceCards, type RunLike, type SourceName } from '../lib/nightscopeSources'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardTitle } from '../components/ui/card'
import { SourceCard } from '../components/nightscope/SourceCard'
import { SourceSetupDialog } from '../components/nightscope/SourceSetupDialog'
import { AlertsCard, ScheduleCard } from '../components/nightscope/SettingsPanels'
import { CanaryCard, LookalikeCard } from '../components/nightscope/HitCards'
import { prefillLineup } from '../components/lineup/prefill'

type ProblemAction = {
  label: string
  screen?: 'overclock' | 'tripwire' | 'apps'
  trial?: boolean
}

type Problem = { message: string; hint: string; unavailable: boolean; action?: ProblemAction }

type ScreenTarget = 'apps' | 'tripwire' | 'lineup' | 'overclock'

// Source names are stored as slugs; the radar reads them as products.
const SOURCE_LABELS: Record<string, string> = {
  github: 'GitHub code',
  'github-repos': 'GitHub repositories',
  itunes: 'App Store',
  web: 'Web pages',
}

/**
 * The core answers {"error": "..."}, which lib/api turns into a CoreError. A
 * core built before the Nightscope routes is a normal state while the Go side
 * lands, so 404/501 become a sentence instead of an error page. Hits and runs
 * come from the store, so they load with Nucleus down; only "Run now" needs it.
 */
function readProblem(e: unknown): Problem {
  if (e instanceof CoreError) {
    const said = e.message.trim()
    if (e.status === 404 || e.status === 501) {
      return {
        message: 'This build has no Nightscope routes yet.',
        hint: 'The radar starts working once the Go side ships its routes.',
        unavailable: true,
      }
    }
    if (e.status === 402) {
      return {
        message: 'Nightscope needs an Overclock licence or a free trial.',
        hint: 'Start the 14-day trial below, or activate a licence on Overclock.',
        unavailable: false,
        action: { label: 'Open Overclock', screen: 'overclock' },
      }
    }
    if (e.status === 502) {
      return {
        message: 'The radar service is not running, so nothing was searched.',
        hint: 'Hits already found still load from the store. Run now will try to start the service; if it keeps failing, restart Vantage and check the log.',
        unavailable: false,
      }
    }
    if (e.status === 409) {
      return {
        message: 'No alert webhook is configured yet.',
        hint: 'Add a Discord or Slack webhook under Alerts, then send a test alert.',
        unavailable: false,
      }
    }
    return {
      message: said || `Sentinel answered ${e.status}.`,
      hint: 'Try again; if it keeps failing, restart Vantage and check its log.',
      unavailable: false,
    }
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return {
    message: said || 'Sentinel did not answer.',
    hint: 'Nightscope reads the store through the local core. Restart Vantage and try again.',
    unavailable: false,
  }
}

/** Zone-free, human date for a real ISO stamp; an unreadable one is shown as-is. */
function stamp(iso?: string) {
  if (!iso) return 'never'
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

function until(iso: string) {
  const d = new Date(iso).getTime()
  if (Number.isNaN(d)) return 'soon'
  const mins = Math.round((d - Date.now()) / 60000)
  if (mins <= 0) return 'now'
  if (mins < 60) return `in ${mins} min`
  const hours = Math.round(mins / 60)
  if (hours < 48) return `in ${hours} h`
  return `in ${Math.round(hours / 24)} d`
}

function duration(run: RunLike | null) {
  if (!run) return ''
  const ms = new Date(run.finished).getTime() - new Date(run.started).getTime()
  if (!Number.isFinite(ms) || ms < 0) return ''
  return ms < 1000 ? '<1 s' : `${Math.round(ms / 1000)} s`
}

function nextSweepLabel(
  remote: NightscopeStatus | null,
  settings: NightscopeSettings | null,
  selectedId: number | null,
  lastRun: RunLike | null,
) {
  if (!remote) return 'Scheduler offline'
  if (selectedId === null) return 'No app selected'
  const entry = remote.apps.find((a) => a.appId === selectedId)
  if (!entry) return 'No sweep scheduled'
  if (entry.due) return 'Sweep due now'
  const started = entry.lastRun?.started ?? lastRun?.started
  if (!started) return 'Sweep due now'
  const hours = remote.intervalHours || settings?.intervalHours || 6
  const next = new Date(started).getTime() + hours * 3600e3
  return `Next sweep ${until(new Date(next).toISOString())}`
}

/**
 * One hit. A canary hit is the only thing on this screen that gets the ember
 * accent: it is a mark off this app, which is evidence rather than a guess.
 */
export function Nightscope({
  apps,
  status,
  onGoTo,
}: {
  apps: AppView[]
  status: CoreStatus
  onGoTo: (target: ScreenTarget) => void
}) {
  const { selectedId, setSelectedId } = useAppSelection()
  const [hits, setHits] = useState<NightscopeHit[]>([])
  const [runs, setRuns] = useState<NightscopeRun[]>([])
  const [canaries, setCanaries] = useState<Canary[] | null>(null)
  const [remote, setRemote] = useState<NightscopeStatus | null>(null)
  const [remoteNote, setRemoteNote] = useState<string | null>(null)
  const [settings, setSettings] = useState<NightscopeSettings | null>(null)
  const [settingsError, setSettingsError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [running, setRunning] = useState<number | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)
  const [openingId, setOpeningId] = useState<number | null>(null)
  const [announcement, setAnnouncement] = useState('')
  const [lastResult, setLastResult] = useState<NightscopeRunResult | null>(null)
  const [savingSource, setSavingSource] = useState<SourceName | null>(null)
  const [setup, setSetup] = useState<'github' | 'brave' | null>(null)
  const [trialBusy, setTrialBusy] = useState(false)
  const [refreshing, setRefreshing] = useState(false)

  const selectedRef = useRef<number | null>(selectedId)
  const seq = useRef(0)
  const canarySeq = useRef(0)

  useEffect(() => {
    selectedRef.current = selectedId
  }, [selectedId])

  const loadFor = useCallback(async (appId: number, quiet = false) => {
    const mine = ++seq.current
    if (!quiet) setLoading(true)
    try {
      const [hitsNext, runsNext] = await Promise.all([
        api.nightscopeHits(appId),
        api.nightscopeRuns(appId, 20),
      ])
      if (mine !== seq.current || appId !== selectedRef.current) return
      setHits(Array.isArray(hitsNext) ? hitsNext : [])
      setRuns(Array.isArray(runsNext) ? runsNext : [])
      setProblem(null)
    } catch (e) {
      if (mine !== seq.current || appId !== selectedRef.current) return
      const p = readProblem(e)
      setProblem(p)
      if (p.unavailable) {
        setHits([])
        setRuns([])
      }
    } finally {
      if (mine === seq.current) setLoading(false)
    }
  }, [])

  const loadCanaries = useCallback(async (appId: number) => {
    const mine = ++canarySeq.current
    try {
      const next = await api.tripwireCanaries(appId)
      if (mine === canarySeq.current) setCanaries(Array.isArray(next) ? next : [])
    } catch {
      if (mine === canarySeq.current) setCanaries(null)
    }
  }, [])

  const loadSettingsAndStatus = useCallback(
    async (quiet = false) => {
      if (status !== 'online') return
      const [settingsResult, statusResult] = await Promise.allSettled([
        api.nightscopeSettings(),
        api.nightscopeStatus(),
      ])
      if (settingsResult.status === 'fulfilled') {
        setSettings(settingsResult.value)
        setSettingsError(null)
      } else {
        setSettings((current) => (quiet ? current : null))
        setSettingsError(readProblem(settingsResult.reason).message)
      }
      if (statusResult.status === 'fulfilled') {
        setRemote(statusResult.value)
        setRemoteNote(null)
      } else {
        setRemote(null)
        setRemoteNote(
          statusResult.reason instanceof CoreError && statusResult.reason.status === 502
            ? 'The radar service is not running. Run now will try to start it; if it keeps failing, restart Vantage.'
            : 'The scheduler status is unavailable; hits below still come from the store.',
        )
      }
    },
    [status],
  )

  // Settings and scheduler status are independent of the selected app; refresh
  // them on a slow poll so a trial or a recovered service becomes visible.
  useEffect(() => {
    if (status !== 'online') return
    void loadSettingsAndStatus()
    const timer = window.setInterval(() => void loadSettingsAndStatus(true), 30_000)
    return () => window.clearInterval(timer)
  }, [status, loadSettingsAndStatus])

  // A new app means no old hits, error or run banner. The shared selector
  // already repairs a removed app; this only clears what belonged to the old id.
  useEffect(() => {
    setHits([])
    setRuns([])
    setCanaries(null)
    setLastResult(null)
    setProblem(null)
    setOpeningId(null)
    setAnnouncement('')
    if (selectedId === null || status !== 'online') return
    void loadFor(selectedId)
    void loadCanaries(selectedId)
  }, [selectedId, status, loadFor, loadCanaries])

  async function refreshAll() {
    if (selectedId === null || refreshing) return
    setRefreshing(true)
    await loadSettingsAndStatus(true)
    await Promise.all([loadFor(selectedId, true), loadCanaries(selectedId)])
    setRefreshing(false)
    setAnnouncement('Nightscope refreshed.')
  }

  async function runNow() {
    if (selectedId === null || running !== null) return
    const appId = selectedId
    const name = apps.find((a) => a.id === appId)?.name ?? 'the app'
    setRunning(appId)
    setProblem(null)
    setLastResult(null)
    setAnnouncement(`Searching public sources for ${name}. This can take a few minutes.`)
    try {
      const res = await api.nightscopeRun(appId)
      if (appId !== selectedRef.current) return
      setLastResult(res)
      await Promise.all([loadFor(appId, true), loadSettingsAndStatus(true)])
      setAnnouncement(
        res.newHits > 0
          ? `Sweep finished: ${res.newHits} new hit(s) for ${name}.`
          : `Sweep finished: nothing new for ${name}.`,
      )
    } catch (e) {
      if (appId !== selectedRef.current) return
      const p = readProblem(e)
      setProblem(p)
      setAnnouncement(`Sweep failed: ${p.message}`)
    } finally {
      setRunning(null)
    }
  }

  async function startTrial() {
    if (trialBusy) return
    setTrialBusy(true)
    setProblem(null)
    try {
      const next = await api.nightscopeStartTrial()
      setSettings(next)
      await loadSettingsAndStatus(true)
      setAnnouncement(`Free trial started. ${next.trialDaysLeft} days left.`)
    } catch (e) {
      const p = readProblem(e)
      setProblem(p)
      setAnnouncement(`Could not start the trial: ${p.message}`)
    } finally {
      setTrialBusy(false)
    }
  }

  async function toggleSource(name: SourceName) {
    if (!settings || savingSource !== null) return
    const enabled = settings.sources.includes(name)
    const next = enabled
      ? settings.sources.filter((s) => s !== name)
      : [...settings.sources, name]
    if (next.length === 0) {
      setProblem({
        message: 'Keep at least one source on.',
        hint: 'Nightscope needs at least one place to look.',
        unavailable: false,
      })
      return
    }
    setSavingSource(name)
    try {
      const saved = await api.nightscopeSave({ sources: next })
      setSettings(saved)
      await loadSettingsAndStatus(true)
      setAnnouncement(`${SOURCE_LABELS[name] ?? name} ${enabled ? 'off' : 'on'}.`)
    } catch (e) {
      const p = readProblem(e)
      setProblem(p)
      setAnnouncement(`Could not change the source: ${p.message}`)
    } finally {
      setSavingSource(null)
    }
  }

  async function openInLineup(hit: NightscopeHit) {
    if (openingId !== null) return
    if (!apps.some((a) => a.id === hit.appId)) {
      setProblem({
        message: 'That app is no longer in Sentinel.',
        hint: 'Add it again from Apps before opening the hit in Lineup.',
        unavailable: false,
      })
      return
    }
    setOpeningId(hit.id)
    setAnnouncement(`Preparing ${hit.title || hit.url} for Lineup.`)
    try {
      const res = await api.nightscopeOpenInLineup(hit.id)
      // Keep the shell's app selector in step with the hit; Lineup consumes the
      // prefill, and the header should say the same app.
      setSelectedId(hit.appId)
      prefillLineup({
        appId: hit.appId,
        caseId: res.caseId,
        suspect: res.suspect,
        autoRun: res.caseId !== undefined,
      })
      onGoTo('lineup')
    } catch (e) {
      const said = e instanceof Error ? e.message.trim() : ''
      setProblem({
        message: said || 'The repository could not be cloned.',
        hint: 'Lineup reads the copy from disk. Check the network and that the repo is still public, then try again. Git must be installed.',
        unavailable: false,
      })
      setAnnouncement(`Could not open it in Lineup: ${said || 'clone failed'}.`)
    } finally {
      setOpeningId(null)
    }
  }

  const app = apps.find((a) => a.id === selectedId)
  const lastStored = lastResult && lastResult.appId === selectedId ? lastResult : null
  const lastRun: RunLike | null = lastStored ?? runs[0] ?? null
  const schedulerOnline = status === 'online' && remote !== null
  const marks = canaries === null ? null : canaries.length
  const cards = sourceCards({
    settings,
    remote,
    lastRun,
    hits,
    hasFolder: app?.hasFolder ?? false,
    marks,
    schedulerOnline,
    appName: app?.name ?? 'this app',
  })
  const readyCount = cards.filter((c) => c.state === 'watching').length
  const dueLabel = nextSweepLabel(remote, settings, selectedId, lastRun)
  const canaryHits = hits.filter((h) => h.kind === 'canary')
  const lookalikes = hits
    .filter((h) => h.kind !== 'canary')
    .sort(
      (a, b) =>
        (b.score ?? 0) - (a.score ?? 0) ||
        new Date(b.firstSeen).getTime() - new Date(a.firstSeen).getTime(),
    )
  const disabled = status !== 'online' || selectedId === null || running !== null || !settings?.entitled
  const alertsLabel = settings ? (settings.hasWebhook ? 'Alerts on' : 'Alerts off') : 'Alerts'
  const trialExpired = Boolean(settings && !settings.entitled && !settings.trialAvailable && !settings.trialActive)

  return (
    <>
      <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
        <div className="max-w-3xl">
          <p className="text-[13px] leading-[1.55] text-ash">
            The radar for copies of{' '}
            <span className="font-medium text-ivory">{app?.name ?? 'your app'}</span>. It checks
            public sources every {settings?.intervalHours ?? 6} hours for your Tripwire marks and
            for names that look like yours.
          </p>
          <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2 text-[11px] text-ash">
            <button
              type="button"
              className="hover:text-ivory"
              onClick={() => onGoTo('tripwire')}
            >
              <span className="text-ivory">
                {marks === null ? 'Marks —' : marks === 0 ? 'No marks yet' : `${marks} marks planted`}
              </span>
              <span className="text-ash-dim"> · Tripwire</span>
            </button>
            <span aria-hidden className="text-seam">|</span>
            <span>
              <span className="text-ivory">{readyCount} of {cards.length} sources ready</span>
            </span>
            <span aria-hidden className="text-seam">|</span>
            <span className="inline-flex items-center gap-1">
              <Clock className="size-3" aria-hidden />
              {dueLabel}
            </span>
            <span aria-hidden className="text-seam">|</span>
            <button
              type="button"
              className="hover:text-ivory"
              onClick={() =>
                document.getElementById('nightscope-alerts')?.scrollIntoView({ behavior: 'smooth' })
              }
            >
              <span className={settings?.hasWebhook ? 'text-ivory' : 'text-ash'}>
                {alertsLabel}
              </span>
            </button>
            {settings?.trialActive && (
              <>
                <span aria-hidden className="text-seam">|</span>
                <Badge tone="gold">Trial · {settings.trialDaysLeft} d left</Badge>
              </>
            )}
          </div>
        </div>
        <div className="flex flex-col items-end gap-1.5">
          <div className="flex items-center gap-2">
            <Button
              variant="ghost"
              size="icon"
              aria-label="Refresh Nightscope"
              title="Refresh Nightscope"
              onClick={() => void refreshAll()}
              loading={refreshing}
              disabled={refreshing || status !== 'online'}
            >
              <RefreshCw />
            </Button>
            <Button
              variant="primary"
              onClick={() => void runNow()}
              disabled={disabled}
              loading={running !== null}
            >
              {running !== null ? 'Sweeping…' : 'Run now'}
            </Button>
          </div>
          <p className="text-right text-[11px] text-ash">
            {running !== null
              ? `Searching for ${apps.find((a) => a.id === running)?.name ?? 'the app'}…`
              : lastRun
                ? `last sweep ${relative(lastRun.started)}`
                : 'no sweep yet'}
          </p>
        </div>
      </div>

      <p role="status" className="sr-only">
        {announcement}
      </p>

      {status !== 'online' && (
        <div className="mb-5 rounded-md border border-seam bg-basalt px-4 py-3 text-sm text-ash">
          <span className="font-medium text-ivory">Vantage is not running.</span> Restart the app;
          Nightscope reads the store through the local core.
        </div>
      )}

      {settingsError && status === 'online' && (
        <div className="mb-5 rounded-md border border-amber/40 bg-basalt px-4 py-3 text-sm text-amber">
          {settingsError}
        </div>
      )}

      {problem && (
        <div role="alert" className="mb-5 rounded-md border border-amber/40 bg-basalt px-4 py-3">
          <p className="text-sm text-amber">{problem.message}</p>
          <p className="mt-1 text-xs text-ash">{problem.hint}</p>
          {problem.action && (
            <Button
              variant="secondary"
              size="sm"
              className="mt-2"
              onClick={() => {
                if (problem.action?.trial) void startTrial()
                else if (problem.action?.screen) onGoTo(problem.action.screen)
              }}
            >
              {problem.action.label}
            </Button>
          )}
        </div>
      )}

      {apps.length === 0 && (
        <Card className="py-10 text-center">
          <CardTitle className="text-base">Nothing to watch yet</CardTitle>
          <CardBody className="mx-auto mt-2 max-w-md">
            Add an app on the Apps screen first. Nightscope searches for its Tripwire marks and for
            App Store listings that resemble its name.
          </CardBody>
          <Button variant="secondary" size="sm" className="mx-auto mt-4" onClick={() => onGoTo('apps')}>
            Add an app
          </Button>
        </Card>
      )}

      {apps.length > 0 && selectedId === null && (
        <Card className="mb-5 py-8 text-center">
          <CardBody>Choose an app in the header to see its radar.</CardBody>
        </Card>
      )}

      {apps.length > 0 && selectedId !== null && (
        <>
          {settings && !settings.entitled && (
            <Card className="mb-5 border-gold/30">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <CardTitle>
                    {trialExpired ? 'Your Nightscope trial ended' : `Try Nightscope free for ${settings.trialDays} days`}
                  </CardTitle>
                  <p className="mt-1 max-w-2xl text-[13px] leading-snug text-ash">
                    {trialExpired
                      ? 'The local trial has expired. Activate Overclock to keep scheduled sweeps and Run now working.'
                      : 'Every source, schedule and alert works during the trial. No card is taken; the trial is stored on this machine.'}
                  </p>
                </div>
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => (trialExpired ? onGoTo('overclock') : void startTrial())}
                  loading={trialBusy}
                  disabled={trialBusy}
                >
                  {trialExpired ? 'Open Overclock' : 'Start free trial'}
                </Button>
              </div>
            </Card>
          )}

          <section aria-labelledby="nightscope-sources" className="mb-6">
            <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
              <div>
                <h2 id="nightscope-sources" className="text-[11px] uppercase tracking-widest text-ash">
                  Where Nightscope looks
                </h2>
                <p className="mt-1 max-w-3xl text-[13px] leading-[1.55] text-ash">
                  Nightscope finds two things: <span className="text-ivory">marks</span> — a unique
                  string copied from your app, which is evidence — and{' '}
                  <span className="text-ivory">lookalikes</span> — a similar name, which is a lead.
                  Public sources only; no logins.
                </p>
              </div>
            </div>

            <ul className="grid gap-3 md:grid-cols-2">
              {cards.map((card) => (
                <li key={card.name}>
                  <SourceCard
                    data={card}
                    busy={savingSource === card.name}
                    lastSource={Boolean(settings && settings.sources.length === 1 && card.enabled)}
                    onToggle={() => void toggleSource(card.name)}
                    onSetup={() => setSetup(card.setup)}
                    onAddFolder={() => onGoTo('apps')}
                    onOpenTripwire={() => onGoTo('tripwire')}
                    onStartTrial={() => void startTrial()}
                    onOpenOverclock={() => onGoTo('overclock')}
                    trialAvailable={Boolean(settings?.trialAvailable)}
                    onShowLastSweep={() =>
                      document
                        .getElementById('nightscope-last-sweep')
                        ?.scrollIntoView({ behavior: 'smooth' })
                    }
                    onShowHits={() =>
                      document
                        .getElementById('nightscope-findings')
                        ?.scrollIntoView({ behavior: 'smooth' })
                    }
                  />
                </li>
              ))}
            </ul>
            {remoteNote && <p className="mt-2 text-[11px] text-amber">{remoteNote}</p>}
          </section>

          <details
            id="nightscope-last-sweep"
            className="group mb-6 scroll-mt-24 border border-seam bg-transparent"
          >
            <summary className="flex cursor-pointer list-none items-start justify-between gap-3 p-6 marker:content-none [&::-webkit-details-marker]:hidden">
              <div>
                <h2 className="text-sm font-semibold tracking-wide text-ivory">Last sweep</h2>
                <p className="mt-1 text-[12px] leading-snug text-ash">
                  {lastRun
                    ? `${relative(lastRun.started)} · ${lastRun.newHits} new · ${lastRun.totalHits} known${duration(lastRun) ? ` · ${duration(lastRun)}` : ''}`
                    : 'Nightscope has not swept yet. Run now, or wait for the schedule.'}
                </p>
              </div>
              <span className="flex shrink-0 items-center gap-2">
                {lastRun ? (
                  <Badge
                    tone={
                      lastRun.status === 'ok'
                        ? 'verdigris'
                        : lastRun.status === 'error' || lastRun.status === 'partial'
                          ? 'amber'
                          : 'ash'
                    }
                  >
                    {lastRun.status}
                  </Badge>
                ) : (
                  <Badge tone="ash">never</Badge>
                )}
                <span className="flex items-center gap-1 text-[11px] text-ash">
                  Details
                  <ChevronDown
                    aria-hidden
                    className="size-4 transition-transform group-open:rotate-180"
                  />
                </span>
              </span>
            </summary>
            <div className="border-t border-seam p-6">
              {lastRun ? (
                <ul className="grid gap-x-6 gap-y-1 text-xs sm:grid-cols-2">
                  {cards.map((card) => (
                    <li key={card.name} className="flex items-center justify-between gap-3 border-b border-seam/40 py-1 last:border-0">
                      <span className="text-ash">{card.label}</span>
                      <span className="text-right text-ivory">
                        {card.lastHits === undefined
                          ? card.state === 'off'
                            ? 'off'
                            : card.state === 'needs-key'
                              ? 'needs a key'
                              : 'not run'
                          : `${card.lastHits} hit${card.lastHits === 1 ? '' : 's'}`}
                        {card.error && <span className="ml-1 text-amber">· failed</span>}
                      </span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-sm text-ash">
                  A sweep searches every enabled source once and stores only what it finds. Nothing
                  is downloaded unless you open a hit in Lineup.
                </p>
              )}
              {runs.length > 1 && (
                <details className="mt-3 border-t border-seam/40 pt-3">
                  <summary className="cursor-pointer text-[11px] uppercase tracking-widest text-ash hover:text-ivory">
                    Previous sweeps
                  </summary>
                  <ul className="mt-2 space-y-1 text-xs">
                    {runs.slice(1, 8).map((run) => (
                      <li key={run.id} className="flex items-center justify-between gap-3">
                        <span className="text-ash">{stamp(run.started)}</span>
                        <span className="text-ivory">
                          {run.status} · {run.newHits} new · {run.totalHits} known
                        </span>
                      </li>
                    ))}
                  </ul>
                </details>
              )}
            </div>
          </details>

          <section
            id="nightscope-findings"
            aria-labelledby="nightscope-findings-title"
            className="mb-6 scroll-mt-24 space-y-6"
          >
            <div className="flex flex-wrap items-baseline justify-between gap-3">
              <div>
                <h2
                  id="nightscope-findings-title"
                  className="text-sm font-semibold tracking-wide text-ivory"
                >
                  What it found
                </h2>
                <p className="mt-1 text-[12px] leading-relaxed text-ash">
                  Copies carrying your marks come first. A similar name is a lead, not proof.
                </p>
              </div>
            </div>

            {loading && <p className="text-sm text-ash">Reading the radar…</p>}

            {!loading && hits.length === 0 && (
              <Card className="py-10 text-center">
                <CardTitle className="text-[15px]">
                  {lastRun
                    ? `Nothing found for ${app?.name ?? 'this app'} yet`
                    : `${app?.name ?? 'This app'} has not been checked yet`}
                </CardTitle>
                <CardBody className="mx-auto mt-2 max-w-[52ch] text-[13px]">
                  {lastRun
                    ? 'The last sweep found no copies and no similar names. Nightscope checks the sources above again on schedule.'
                    : 'Run a sweep now, or wait for the next scheduled check. A copy only shows up once something public carries a mark.'}
                </CardBody>
                <Button
                  variant="secondary"
                  size="sm"
                  className="mt-4"
                  onClick={() => void runNow()}
                  disabled={disabled}
                >
                  Run now
                </Button>
              </Card>
            )}

            {!loading && hits.length > 0 && (
              <>
                <section aria-labelledby="nightscope-copies" className="space-y-3">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <h3
                        id="nightscope-copies"
                        className={cn(
                          'text-[12px] font-semibold uppercase tracking-[0.08em]',
                          canaryHits.length > 0 ? 'text-ember' : 'text-ash',
                        )}
                      >
                        Copies found
                      </h3>
                      <p className="mt-1 text-[12px] leading-relaxed text-ash">
                        A copy containing a hidden mark from your app.
                      </p>
                    </div>
                    <Badge tone={canaryHits.length > 0 ? 'ember' : 'ash'}>
                      {canaryHits.length}
                    </Badge>
                  </div>
                  {canaryHits.length > 0 ? (
                    <ul className="space-y-3">
                      {canaryHits.map((h) => (
                        <CanaryCard
                          key={h.id}
                          hit={h}
                          opening={openingId === h.id}
                          onOpen={openInLineup}
                        />
                      ))}
                    </ul>
                  ) : (
                    <p className="text-[13px] text-ash">
                      No copy has carried one of your marks yet.
                    </p>
                  )}
                </section>

                <section aria-labelledby="nightscope-similar" className="space-y-3">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <h3
                        id="nightscope-similar"
                        className="text-[12px] font-semibold uppercase tracking-[0.08em] text-ivory"
                      >
                        Similar apps
                      </h3>
                      <p className="mt-1 text-[12px] leading-relaxed text-ash">
                        Listings with a name close to yours. No mark was found in these.
                      </p>
                    </div>
                    <Badge tone="ash">{lookalikes.length}</Badge>
                  </div>
                  {lookalikes.length > 0 ? (
                    <ul className="grid gap-4 md:grid-cols-2">
                      {lookalikes.map((h) => (
                        <LookalikeCard
                          key={h.id}
                          hit={h}
                          appName={app?.name ?? 'your app'}
                          opening={openingId === h.id}
                          onOpen={openInLineup}
                        />
                      ))}
                    </ul>
                  ) : (
                    <p className="text-[13px] text-ash">No similar app names found.</p>
                  )}
                </section>
              </>
            )}
          </section>

          <details
            id="nightscope-alerts"
            className="group scroll-mt-24 border border-seam bg-transparent"
          >
            <summary className="flex cursor-pointer list-none items-start justify-between gap-3 p-6 marker:content-none [&::-webkit-details-marker]:hidden">
              <div>
                <h2 className="text-sm font-semibold tracking-wide text-ivory">
                  Alerts and scope
                </h2>
                <p className="mt-1 text-[12px] leading-relaxed text-ash">
                  {settings
                    ? settings.hasWebhook
                      ? `Alerts go to ${settings.webhookHost} · checked every ${settings.intervalHours} h`
                      : `No alerts set up yet · checked every ${settings.intervalHours} h`
                    : 'Alert settings are unavailable right now.'}
                </p>
              </div>
              <span className="flex shrink-0 items-center gap-1.5 text-[11px] text-ash">
                Edit
                <ChevronDown
                  aria-hidden
                  className="size-4 transition-transform group-open:rotate-180"
                />
              </span>
            </summary>
            <div className="grid gap-4 border-t border-seam p-6 lg:grid-cols-2">
              <ScheduleCard
                settings={settings}
                nextSweep={dueLabel}
                onSaved={setSettings}
                onProblem={(message) =>
                  setProblem({ message, hint: 'Try again, or restart Vantage.', unavailable: false })
                }
              />
              <AlertsCard
                settings={settings}
                onSaved={setSettings}
                onProblem={(message) =>
                  setProblem({ message, hint: 'Try again, or restart Vantage.', unavailable: false })
                }
              />
            </div>
          </details>
        </>
      )}

      <SourceSetupDialog
        kind={setup}
        settings={settings}
        onClose={() => setSetup(null)}
        onSaved={(next) => {
          setSettings(next)
          setAnnouncement('Source settings saved.')
          void loadSettingsAndStatus(true)
        }}
      />
    </>
  )
}
