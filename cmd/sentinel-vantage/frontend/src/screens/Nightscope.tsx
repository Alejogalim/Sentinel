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
import { useAppSelection } from '../lib/appSelection'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Callout } from '../components/screen/Callout'
import { EmptyState } from '../components/screen/EmptyState'
import { inputClass, labelClass } from '../components/screen/fields'
import { GroupedTable, RowPrimary, type RowGroup } from '../components/screen/GroupedTable'
import { cn } from '../lib/utils'
import { Screen } from '../components/screen/Panel'
import { Step } from '../components/screen/Step'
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
 * from the store, so they load with Nucleus down; only "Check now" needs it.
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

/** The settings as rows: a label and its hint on the left, the control on the right. */
function SettingRow({
  label,
  htmlFor,
  hint,
  children,
}: {
  label: string
  htmlFor: string
  hint?: string
  children: React.ReactNode
}) {
  return (
    <div className="grid gap-2 py-4 first:pt-0 lg:grid-cols-[minmax(0,220px)_minmax(0,1fr)] lg:gap-6">
      <div>
        <label htmlFor={htmlFor} className={labelClass}>
          {label}
        </label>
        {hint && <p className="mt-1 text-[12px] leading-[1.55] text-ash-dim">{hint}</p>}
      </div>
      <div className="min-w-0">{children}</div>
    </div>
  )
}

/** The settings: webhook, ignore list, own listings, interval, and their saves. */
function SettingsRows({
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
    <div className="divide-y divide-seam/60">
      <SettingRow
        label="Webhook URL"
        htmlFor="nightscope-webhook"
        hint="Discord and Slack incoming webhooks both work; the shape is chosen from the host. The URL is a credential: the core never sends it back, only the host it points at."
      >
        <div className="flex flex-wrap items-center gap-2">
          {settings?.hasWebhook && <Badge tone="gold">{settings.webhookHost}</Badge>}
        </div>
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
          className={cn(inputClass, 'mt-2')}
        />
      </SettingRow>

      <SettingRow
        label="Ignored repos"
        htmlFor="nightscope-ignore"
        hint="Repos a hit is never reported from. Keep this one here: the radar must not alert on our own source."
      >
        <input
          id="nightscope-ignore"
          value={ignore}
          onChange={(e) => setIgnore(e.target.value)}
          placeholder="owner/repo, owner/other"
          spellCheck={false}
          className={inputClass}
        />
      </SettingRow>

      <SettingRow
        label="Your own store listings"
        htmlFor="nightscope-own"
        hint="Listings the lookalike search must skip: your own app-store id or seller name, so the radar does not report you to yourself."
      >
        <input
          id="nightscope-own"
          value={own}
          onChange={(e) => setOwn(e.target.value)}
          placeholder="track id or exact seller name, comma-separated"
          spellCheck={false}
          className={inputClass}
        />
      </SettingRow>

      <SettingRow label="Sweep every (hours)" htmlFor="nightscope-interval">
        <div className="flex flex-wrap items-center gap-2">
          <input
            id="nightscope-interval"
            type="number"
            min={1}
            value={interval}
            onChange={(e) => setInterval(e.target.value)}
            className={cn(inputClass, 'sm:w-28')}
          />
          <Button variant="secondary" onClick={() => void save()} disabled={busy !== null}>
            {busy === 'save' ? 'Saving…' : 'Save'}
          </Button>
          <Button variant="secondary" onClick={() => void test()} disabled={busy !== null}>
            {busy === 'test' ? 'Sending…' : 'Send test alert'}
          </Button>
        </div>
        {note && (
          <p role="status" className={cn('mt-2 text-[13px]', note.ok ? 'text-verdigris' : 'text-ember')}>
            {note.text}
          </p>
        )}
      </SettingRow>
    </div>
  )
}

/** One hit's where and why: the path or the matched mark, the similarity, and when it was seen. */
function hitDetail(hit: NightscopeHit) {
  const similarity =
    typeof hit.score === 'number' && Number.isFinite(hit.score) && hit.score > 0
      ? `${Math.round(hit.score * 100)}% similar`
      : ''
  return (
    <>
      <span className="block">
        {[similarity, hit.path].filter(Boolean).join(' · ') || (hit.kind === 'canary' ? 'carries a mark' : 'similar name')}
      </span>
      {hit.canary && (
        <span className={cn('mt-1 block font-mono text-[11px]', hit.kind === 'canary' ? 'text-ember' : 'text-ash')}>
          {hit.canary}
        </span>
      )}
      {hit.snippet && <span className="mt-1 block max-w-2xl font-mono text-[11px] leading-snug text-ash">{hit.snippet}</span>}
      <span className="mt-1 block text-[11px] text-ash-dim">
        first seen {stamp(hit.firstSeen)}
        {hit.lastSeen !== hit.firstSeen && ` · last seen ${relative(hit.lastSeen)}`}
      </span>
    </>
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
  const { selectedId: selected } = useAppSelection()
  const [hits, setHits] = useState<NightscopeHit[]>([])
  const [runs, setRuns] = useState<NightscopeRun[]>([])
  const [remote, setRemote] = useState<NightscopeStatus | null>(null)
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

  // Status and settings load when the screen is reachable. The status relay
  // needs Nucleus, so it is an optional read rather than a blocker: the hits
  // below come from the store either way.
  useEffect(() => {
    if (status !== 'online') return
    let live = true
    void (async () => {
      try {
        const s = await api.nightscopeStatus()
        if (live) setRemote(s)
      } catch {
        if (live) setRemote(null)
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
  const sources = remote?.sources ?? lastRun?.sources ?? []
  const disabled = status !== 'online' || problem?.unavailable === true

  // Canary hits first within each source, so the mark-bearing copies lead.
  const groups: RowGroup[] = []
  const bySource = new Map<string, NightscopeHit[]>()
  for (const h of [...hits].sort((a, b) => Number(b.kind === 'canary') - Number(a.kind === 'canary'))) {
    const list = bySource.get(h.source)
    if (list) list.push(h)
    else bySource.set(h.source, [h])
  }
  for (const [source, list] of bySource) {
    groups.push({
      key: source,
      label: SOURCE_LABELS[source] ?? source,
      rows: list.map((h) => ({
        key: String(h.id),
        primary: (
          <RowPrimary mono={false} value={h.title || h.repo || h.url} sub={h.repo && h.title ? h.repo : undefined} />
        ),
        detail: hitDetail(h),
        status: (
          <>
            <Badge tone={h.kind === 'canary' ? 'ember' : 'ash'}>{h.kind === 'canary' ? 'canary hit' : 'lookalike'}</Badge>
            <a
              href={h.url}
              target="_blank"
              rel="noreferrer noopener"
              className="inline-flex h-10 items-center justify-center border border-seam px-3 text-[12px] text-ash transition-colors hover:border-gold/50 hover:text-ivory md:h-8"
            >
              Open
            </a>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => void openInLineup(h)}
              disabled={openingId !== null}
              aria-label={`Compare ${h.title || h.url} in Lineup`}
            >
              {openingId === h.id ? 'Preparing…' : 'Compare in Lineup'}
            </Button>
          </>
        ),
      })),
    })
  }

  return (
    <>
      <p role="status" className="sr-only">
        {announcement}
      </p>

      {apps.length === 0 ? (
        <EmptyState title="Nothing to watch yet">
          Add an app on the Apps screen first. Nightscope searches for that app's Tripwire marks and for
          listings that resemble its name.
        </EmptyState>
      ) : (
        <Screen>
          <Step
            id="nightscope-step"
            step={1}
            title="What to watch"
            description="The radar sweeps public sources for this app's marks and lookalike names, then alerts your webhook."
            done={lastRun !== undefined}
            action={
              <div className="flex flex-col items-start gap-1.5 lg:items-end">
                <Button variant="primary" onClick={() => void runNow()} disabled={disabled || selected === null || running}>
                  {running ? 'Sweeping…' : 'Check now'}
                </Button>
                <p className="text-[12px] text-ash">
                  {running
                    ? 'Searching… this can take a few minutes.'
                    : lastRun
                      ? `last sweep ${relative(lastRun.started)}`
                      : 'no sweep yet'}
                </p>
              </div>
            }
          >
            <div className="space-y-5">
              {status !== 'online' && (
                <Callout>
                  <span className="font-medium text-ivory">Vantage core is not running.</span> Nightscope
                  reads the store through the core on <code className="font-mono text-ivory">:7710</code>;
                  start it with <code className="font-mono text-ivory">make dev</code>.
                </Callout>
              )}

              {problem && (
                <Callout tone="ember" role="alert">
                  <p>{problem.message}</p>
                  <p className="mt-1 text-[12px] text-ash">{problem.hint}</p>
                </Callout>
              )}

              {lastResult && (
                <Callout>
                  Run {lastResult.runId} finished {lastResult.status}:{' '}
                  <span className="text-ivory">{lastResult.newHits} new</span> of {lastResult.totalHits} watched.
                  {lastResult.notified && <span className="text-verdigris"> Alert delivered.</span>}
                  {lastResult.notifyError && (
                    <span className="text-ember"> Alert failed: {lastResult.notifyError}.</span>
                  )}
                  {!lastResult.notified && lastResult.newHits > 0 && !lastResult.notifyError && (
                    <span className="text-ash"> No webhook configured, so nothing was sent.</span>
                  )}
                </Callout>
              )}

              {sources.length > 0 && (
                <div className="flex flex-wrap items-center gap-2" aria-label="Sources">
                  {sources.map((x) => (
                    <span
                      key={x.name}
                      title={x.enabled ? undefined : x.reason}
                      className={cn(
                        'inline-flex items-center gap-1.5 border px-2.5 py-1 text-[11px]',
                        x.enabled ? 'border-gold/40 text-gold' : 'border-seam text-ash',
                      )}
                    >
                      <span aria-hidden className={cn('size-1.5 rounded-full', x.enabled ? 'bg-gold' : 'bg-ash/40')} />
                      {SOURCE_LABELS[x.name] ?? x.name}
                      {!x.enabled && x.reason && <span className="text-ash-dim">— {x.reason}</span>}
                      {x.enabled && x.error && <span className="text-ember">— {x.error}</span>}
                    </span>
                  ))}
                  {remote && <span className="text-[12px] text-ash-dim">scheduled every {remote.intervalHours} h</span>}
                </div>
              )}

              <SettingsRows settings={settings} onSaved={setSettings} />
            </div>
          </Step>

          <Step
            id="nightscope-step"
            step={2}
            title="Possible copies"
            description="Hits from public sources, grouped by where they were found. A canary hit carries one of this app's marks; a lookalike only shares its name."
            done={hits.length > 0}
          >
            {loading && <p className="text-[13px] text-ash">Loading hits…</p>}

            {!loading && hits.length === 0 && (
              <p className="text-[13px] leading-[1.55] text-ash">
                {app ? (
                  <>
                    Nothing found for {app.name} yet. Check now, or wait for the next scheduled sweep. A canary
                    only shows up once something public carries it.
                  </>
                ) : (
                  'Pick an app to see what the radar has found.'
                )}
              </p>
            )}

            {groups.length > 0 && (
              <GroupedTable
                caption="Possible copies, grouped by source"
                columns={['Hit', 'Where and why', 'Status']}
                groups={groups}
              />
            )}
          </Step>
        </Screen>
      )}
    </>
  )
}
