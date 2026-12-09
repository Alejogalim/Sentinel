import { useCallback, useEffect, useRef, useState } from 'react'
import {
  api,
  CoreError,
  type NightscopeHit,
  type NightscopeRun,
  type NightscopeRunResult,
  type NightscopeSettings,
  type NightscopeStatus,
} from '../lib/api'
import type { AppView } from '../lib/useApps'
import type { CoreStatus } from '../lib/useCore'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '../components/ui/card'
import { cn } from '../lib/utils'
import { prefillLineup } from '../components/lineup/prefill'

type Problem = { message: string; hint: string; unavailable: boolean }

// Source names are stored as slugs; the radar reads them as products.
const SOURCE_LABELS: Record<string, string> = {
  github: 'GitHub',
  'github-repos': 'GitHub repos',
  itunes: 'App Store',
  web: 'Web',
}

/**
 * The core answers {"error": "..."}, which lib/api turns into a CoreError. A
 * core built before the Nightscope routes is a normal state while the Go side
 * lands, so 404 becomes a sentence instead of an error page. Hits and runs come
 * from the store, so they load with Nucleus down; only "Run now" needs it.
 */
function readProblem(e: unknown): Problem {
  if (e instanceof CoreError) {
    const said = e.message.trim()
    if (e.status === 404 || e.status === 501) {
      return {
        message: 'This core build has no Nightscope routes yet.',
        hint: 'The radar starts working once the Go side ships its routes.',
        unavailable: true,
      }
    }
    if (e.status === 502) {
      return {
        message: 'Nucleus is not answering, so nothing was searched.',
        hint: 'Hits already found still load from the store. Start Nucleus on :7700 (make dev) to run a sweep now.',
        unavailable: false,
      }
    }
    if (e.status === 409) {
      return {
        message: 'No webhook is configured yet.',
        hint: 'Save a Discord or Slack webhook URL below, then test it.',
        unavailable: false,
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
    hint: 'Nightscope reads the store through the core on :7710. Start it with make dev and try again.',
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

/**
 * One hit. A canary hit is the only thing on this screen that gets the ember
 * accent: it is a mark off this app, which is evidence rather than a guess.
 */
function HitRow({
  hit,
  onOpen,
  opening,
}: {
  hit: NightscopeHit
  onOpen: (hit: NightscopeHit) => void
  opening: boolean
}) {
  const isCanary = hit.kind === 'canary'
  const similarity =
    typeof hit.score === 'number' && Number.isFinite(hit.score) && hit.score > 0
      ? `${Math.round(hit.score * 100)}% similar`
      : ''
  const source = SOURCE_LABELS[hit.source] ?? hit.source
  return (
    <li
      className={cn(
        'rounded-md border px-4 py-3',
        isCanary ? 'border-ember/40 bg-basalt' : 'border-seam bg-basalt/60',
      )}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={isCanary ? 'ember' : 'ash'}>{isCanary ? 'canary hit' : 'lookalike'}</Badge>
            <span className="text-[11px] uppercase tracking-widest text-ash">
              {source}
            </span>
            {similarity && <span className="text-[11px] text-ash">{similarity}</span>}
          </div>
          <div className="mt-1.5 truncate text-sm font-medium text-ivory">
            {hit.title || hit.repo || hit.url}
          </div>
          <div className="mt-0.5 text-xs text-ash">
            {hit.path && <span className="font-mono">{hit.path}</span>}
            {hit.path && hit.canary && ' · '}
            {hit.canary && (
              <span className={isCanary ? 'font-mono text-ember' : 'font-mono'}>{hit.canary}</span>
            )}
          </div>
          {hit.snippet && (
            <p className="mt-2 max-w-2xl font-mono text-[11px] leading-snug text-ash/80">
              {hit.snippet}
            </p>
          )}
          <div className="mt-1.5 text-[11px] text-ash/70">
            first seen {stamp(hit.firstSeen)}
            {hit.lastSeen !== hit.firstSeen && ` · last seen ${relative(hit.lastSeen)}`}
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <a
            href={hit.url}
            target="_blank"
            rel="noreferrer noopener"
            className="rounded-md border border-seam px-2.5 py-1 text-xs text-ash hover:text-ivory"
          >
            Open
          </a>
          <Button
            size="sm"
            variant="secondary"
            onClick={() => onOpen(hit)}
            disabled={opening}
            aria-label={`Compare ${hit.title || hit.url} in Lineup`}
          >
            {opening ? 'Preparing…' : 'Compare in Lineup'}
          </Button>
        </div>
      </div>
    </li>
  )
}

/** The settings panel: webhook, ignore list, enabled sources, interval. */
function SettingsPanel({
  settings,
  onSaved,
}: {
  settings: NightscopeSettings | null
  onSaved: (next: NightscopeSettings) => void
}) {
  const [webhook, setWebhook] = useState('')
  const [ignore, setIgnore] = useState('')
  const [own, setOwn] = useState('')
  const [interval, setInterval] = useState('6')
  const [busy, setBusy] = useState<'save' | 'test' | null>(null)
  const [note, setNote] = useState<{ ok: boolean; text: string } | null>(null)
  const synced = useRef(false)

  // The stored values arrive after the first render; fill the fields once.
  useEffect(() => {
    if (!settings || synced.current) return
    synced.current = true
    setIgnore(settings.ignoreRepos.join(', '))
    // The API may omit or null this (older core); a bare join() used to take the
    // whole app down with it.
    setOwn((settings.ownListings ?? []).join(', '))
    setInterval(String(settings.intervalHours))
  }, [settings])

  async function save() {
    if (busy) return
    setBusy('save')
    setNote(null)
    try {
      const next = await api.nightscopeSave({
        // Empty keeps the stored webhook: the core never sends it back.
        ...(webhook.trim() ? { webhookURL: webhook.trim() } : {}),
        ignoreRepos: ignore
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        ownListings: own
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        intervalHours: Number(interval) || 6,
      })
      setWebhook('')
      onSaved(next)
      setNote({ ok: true, text: 'Settings saved.' })
    } catch (e) {
      const p = readProblem(e)
      setNote({ ok: false, text: p.message })
    } finally {
      setBusy(null)
    }
  }

  async function test() {
    if (busy) return
    setBusy('test')
    setNote(null)
    try {
      const res = await api.nightscopeTestWebhook()
      setNote({ ok: true, text: `Test alert delivered to ${res.webhookHost}.` })
    } catch (e) {
      const p = readProblem(e)
      setNote({ ok: false, text: p.message })
    } finally {
      setBusy(null)
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Alerts and scope</CardTitle>
        {settings?.hasWebhook && <Badge tone="gold">{settings.webhookHost}</Badge>}
      </CardHeader>
      <CardBody className="space-y-4">
        <div>
          <label
            htmlFor="nightscope-webhook"
            className="mb-1.5 block text-[10px] uppercase tracking-widest text-ash"
          >
            Webhook URL
          </label>
          <input
            id="nightscope-webhook"
            type="password"
            value={webhook}
            onChange={(e) => setWebhook(e.target.value)}
            placeholder={
              settings?.hasWebhook
                ? `${settings.webhookHost} — stored; type a new URL to replace it`
                : 'https://discord.com/api/webhooks/… or a Slack webhook'
            }
            spellCheck={false}
            autoComplete="off"
            className="h-9 w-full rounded-md border border-seam bg-void px-3 text-sm text-ivory placeholder:text-ash/60"
          />
          <p className="mt-1.5 text-[11px] text-ash/70">
            Discord and Slack incoming webhooks both work; the shape is chosen from the host. The
            URL is a credential: the core never sends it back, only the host it points at.
          </p>
        </div>

        <div>
          <label
            htmlFor="nightscope-ignore"
            className="mb-1.5 block text-[10px] uppercase tracking-widest text-ash"
          >
            Ignored repos
          </label>
          <input
            id="nightscope-ignore"
            value={ignore}
            onChange={(e) => setIgnore(e.target.value)}
            placeholder="owner/repo, owner/other"
            spellCheck={false}
            className="h-9 w-full rounded-md border border-seam bg-void px-3 text-sm text-ivory placeholder:text-ash/60"
          />
          <p className="mt-1.5 text-[11px] text-ash/70">
            Repos a hit is never reported from. Keep this one here: the radar must not alert on our
            own source.
          </p>
        </div>

        <div>
          <label
            htmlFor="nightscope-own"
            className="mb-1.5 block text-[10px] uppercase tracking-widest text-ash"
          >
            Your own store listings
          </label>
          <input
            id="nightscope-own"
            value={own}
            onChange={(e) => setOwn(e.target.value)}
            placeholder="track id or exact seller name, comma-separated"
            spellCheck={false}
            className="h-9 w-full rounded-md border border-seam bg-void px-3 text-sm text-ivory placeholder:text-ash/60"
          />
          <p className="mt-1.5 text-[11px] text-ash/70">
            Listings the lookalike search must skip: your own app-store id or seller name, so the
            radar does not report you to yourself.
          </p>
        </div>

        <div className="flex flex-wrap items-end gap-3">
          <div>
            <label
              htmlFor="nightscope-interval"
              className="mb-1.5 block text-[10px] uppercase tracking-widest text-ash"
            >
              Sweep every (hours)
            </label>
            <input
              id="nightscope-interval"
              type="number"
              min={1}
              value={interval}
              onChange={(e) => setInterval(e.target.value)}
              className="h-9 w-24 rounded-md border border-seam bg-void px-3 text-sm text-ivory"
            />
          </div>
          <Button variant="primary" onClick={() => void save()} disabled={busy !== null}>
            {busy === 'save' ? 'Saving…' : 'Save'}
          </Button>
          <Button variant="secondary" onClick={() => void test()} disabled={busy !== null}>
            {busy === 'test' ? 'Sending…' : 'Send test alert'}
          </Button>
        </div>
        {note && (
          <p role="status" className={cn('text-xs', note.ok ? 'text-verdigris' : 'text-ember')}>
            {note.text}
          </p>
        )}
      </CardBody>
    </Card>
  )
}

export function Nightscope({
  apps,
  status,
  onOpenLineup,
}: {
  apps: AppView[]
  status: CoreStatus
  /** Switches the shell to Lineup, which consumes the prefill set below. */
  onOpenLineup: () => void
}) {
  const [selected, setSelected] = useState<number | null>(apps[0]?.id ?? null)
  const [hits, setHits] = useState<NightscopeHit[]>([])
  const [runs, setRuns] = useState<NightscopeRun[]>([])
  const [remote, setRemote] = useState<NightscopeStatus | null>(null)
  // Status is optional (it needs Nucleus). Saying so is better than silently
  // hiding the schedule and source chips.
  const [remoteNote, setRemoteNote] = useState<string | null>(null)
  const [settings, setSettings] = useState<NightscopeSettings | null>(null)
  const [loading, setLoading] = useState(false)
  const [running, setRunning] = useState(false)
  const [problem, setProblem] = useState<Problem | null>(null)
  const [openingId, setOpeningId] = useState<number | null>(null)
  const [announcement, setAnnouncement] = useState('')
  const [lastResult, setLastResult] = useState<NightscopeRunResult | null>(null)

  const selectedRef = useRef<number | null>(selected)
  const seq = useRef(0)

  useEffect(() => {
    if (selected === null && apps.length > 0) setSelected(apps[0].id)
  }, [apps, selected])

  useEffect(() => {
    selectedRef.current = selected
  }, [selected])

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

  // Status, settings and the app's hits load when the screen is reachable. The
  // status relay needs Nucleus, so it is an optional panel rather than a
  // blocker: the hits below come from the store either way.
  useEffect(() => {
    if (status !== 'online') return
    let live = true
    void (async () => {
      try {
        const s = await api.nightscopeStatus()
        if (live) {
          setRemote(s)
          setRemoteNote(null)
        }
      } catch (e) {
        if (!live) return
        setRemote(null)
        setRemoteNote(
          e instanceof Error && /502|503|unavailable/i.test(e.message)
            ? 'Nucleus is not answering; showing the hits already stored.'
            : 'The status panel is unavailable; hits below are still from the store.',
        )
      }
    })()
    void (async () => {
      try {
        const s = await api.nightscopeSettings()
        if (live) setSettings(s)
      } catch {
        if (live) setSettings(null)
      }
    })()
    return () => {
      live = false
    }
  }, [status])

  useEffect(() => {
    if (selected === null || status !== 'online') return
    void loadFor(selected)
  }, [selected, status, loadFor])

  async function runNow() {
    if (selected === null || running) return
    const appId = selected
    const name = apps.find((a) => a.id === appId)?.name ?? 'the app'
    setRunning(true)
    setProblem(null)
    setLastResult(null)
    setAnnouncement(`Searching public sources for ${name}. This can take a few minutes.`)
    try {
      const res = await api.nightscopeRun(appId)
      if (appId !== selectedRef.current) return
      setLastResult(res)
      await loadFor(appId, true)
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
      setRunning(false)
    }
  }

  async function openInLineup(hit: NightscopeHit) {
    if (openingId !== null) return
    setOpeningId(hit.id)
    setAnnouncement(`Preparing ${hit.title || hit.url} for Lineup.`)
    try {
      const res = await api.nightscopeOpenInLineup(hit.id)
      // The core filed a case for this hit; Lineup opens it and compares the
      // copy there, so the progress and any failure show in one place.
      prefillLineup({
        appId: hit.appId,
        caseId: res.caseId,
        suspect: res.suspect,
        autoRun: res.caseId !== undefined,
      })
      onOpenLineup()
    } catch (e) {
      // A failure here is the clone, not Nucleus: the hit came from the store,
      // so no scheduler was involved.
      const said = e instanceof Error ? e.message.trim() : ''
      const p: Problem = {
        message: said || 'The repository could not be cloned.',
        hint: 'Lineup reads the copy from disk. Check the network and that the repo is still public, then try again.',
        unavailable: false,
      }
      setProblem(p)
      setAnnouncement(`Could not open it in Lineup: ${p.message}`)
    } finally {
      setOpeningId(null)
    }
  }

  const app = apps.find((a) => a.id === selected)
  const lastRun = runs[0]
  const canaryHits = hits.filter((h) => h.kind === 'canary')
  const lookalikes = hits.filter((h) => h.kind !== 'canary')
  const sources = remote?.sources ?? lastRun?.sources ?? []
  const disabled = status !== 'online' || problem?.unavailable === true

  return (
    <>
      <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold">Nightscope</h1>
          <p className="mt-1 text-sm text-ash">
            A scheduled radar for Tripwire marks and lookalikes. It sweeps public sources, tells you
            the moment a mark shows up, and hands the hit to Lineup.
          </p>
        </div>
        <div className="flex flex-col items-end gap-1.5">
          <Button
            variant="primary"
            onClick={() => void runNow()}
            disabled={disabled || selected === null || running}
          >
            {running ? 'Sweeping…' : 'Run now'}
          </Button>
          <p className="text-right text-[11px] text-ash">
            {running
              ? 'Searching… this can take a few minutes.'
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
          <span className="font-medium text-ivory">Vantage core is not running.</span> Nightscope
          reads the store through the core on{' '}
          <code className="font-mono text-ivory">:7710</code>; start it with{' '}
          <code className="font-mono text-ivory">make dev</code>.
        </div>
      )}

      {problem && (
        <div role="alert" className="mb-5 rounded-md border border-ember/40 bg-basalt px-4 py-3">
          <p className="text-sm text-ember">{problem.message}</p>
          <p className="mt-1 text-xs text-ash">{problem.hint}</p>
        </div>
      )}

      {apps.length === 0 && (
        <Card className="py-10 text-center">
          <CardTitle className="text-base">Nothing to watch yet</CardTitle>
          <CardBody className="mx-auto mt-2 max-w-md">
            Add an app on the Apps screen first. Nightscope searches for that app's Tripwire marks
            and for listings that resemble its name.
          </CardBody>
        </Card>
      )}

      {apps.length > 0 && (
        <div className="mb-5">
          <div className="mb-1.5 text-[10px] uppercase tracking-widest text-ash">App</div>
          <div className="flex flex-wrap gap-2" role="group" aria-label="App to watch">
            {apps.map((a) => (
              <button
                key={a.id}
                type="button"
                aria-pressed={a.id === selected}
                onClick={() => setSelected(a.id)}
                className={cn(
                  'rounded-md border px-3 py-1.5 text-xs',
                  a.id === selected
                    ? 'border-gold/50 bg-raised font-medium text-ivory'
                    : 'border-seam text-ash hover:text-ivory',
                )}
              >
                {a.name}
              </button>
            ))}
          </div>
        </div>
      )}

      {sources.length > 0 && (
        <div className="mb-5 flex flex-wrap items-center gap-2" aria-label="Sources">
          {sources.map((s) => (
            <span
              key={s.name}
              title={s.enabled ? undefined : s.reason}
              className={cn(
                'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px]',
                s.enabled ? 'border-gold/40 text-gold' : 'border-seam text-ash',
              )}
            >
              <span
                aria-hidden
                className={cn('size-1.5 rounded-full', s.enabled ? 'bg-gold' : 'bg-ash/40')}
              />
              {SOURCE_LABELS[s.name] ?? s.name}
              {!s.enabled && s.reason && (
                <span className="text-ash/70">— {s.reason}</span>
              )}
              {s.enabled && s.error && <span className="text-ember">— {s.error}</span>}
            </span>
          ))}
          {remote && (
            <span className="text-[11px] text-ash/70">
              scheduled every {remote.intervalHours} h
            </span>
          )}
        </div>
      )}

      {lastResult && (
        <div className="mb-5 rounded-md border border-seam bg-basalt px-4 py-3 text-sm text-ash">
          Run {lastResult.runId} finished {lastResult.status}:{' '}
          <span className="text-ivory">{lastResult.newHits} new</span> of{' '}
          {lastResult.totalHits} watched.
          {lastResult.notified && <span className="text-verdigris"> Alert delivered.</span>}
          {lastResult.notifyError && (
            <span className="text-ember"> Alert failed: {lastResult.notifyError}.</span>
          )}
          {!lastResult.notified && lastResult.newHits > 0 && !lastResult.notifyError && (
            <span className="text-ash"> No webhook configured, so nothing was sent.</span>
          )}
        </div>
      )}

      <div className="mb-6 space-y-3">
        <CardHeader className="mb-0">
          <CardTitle>
            Hits
            {hits.length > 0 && <span className="ml-2 text-ash">{hits.length}</span>}
          </CardTitle>
          {lastRun && (
            <span className="text-[11px] text-ash">last sweep {stamp(lastRun.started)}</span>
          )}
        </CardHeader>

        {loading && <p className="text-sm text-ash">Loading hits…</p>}

        {!loading && hits.length === 0 && (
          <Card>
            <CardBody>
              {app ? (
                <>
                  Nothing found for {app.name} yet. Run a sweep now, or wait for the next scheduled
                  one. A canary only shows up once something public carries it.
                </>
              ) : (
                'Pick an app to see what the radar has found.'
              )}
            </CardBody>
          </Card>
        )}

        {canaryHits.length > 0 && (
          <>
            <div className="text-[10px] uppercase tracking-widest text-ember">
              Canary hits — a mark off this app
            </div>
            <ul className="space-y-2">
              {canaryHits.map((h) => (
                <HitRow
                  key={h.id}
                  hit={h}
                  onOpen={openInLineup}
                  opening={openingId === h.id}
                />
              ))}
            </ul>
          </>
        )}

        {lookalikes.length > 0 && (
          <>
            <div className="pt-2 text-[10px] uppercase tracking-widest text-ash">
              Lookalikes — similar names, no mark
            </div>
            <ul className="space-y-2">
              {lookalikes.map((h) => (
                <HitRow
                  key={h.id}
                  hit={h}
                  onOpen={openInLineup}
                  opening={openingId === h.id}
                />
              ))}
            </ul>
          </>
        )}
      </div>

      <SettingsPanel settings={settings} onSaved={setSettings} />
    </>
  )
}
