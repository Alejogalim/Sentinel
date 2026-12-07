import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  api,
  type VantageCategory,
  type VantageFinding,
  type VantageAuthMeta,
  type VantageFindingRow,
  type VantageOwnership,
  type VantageFix,
  type VantageFixResult,
  type VantageReport,
  type VantageRunSummary,
  type VantageSeverity,
  type VantageStatus,
  type VantageStep,
  type VantageVerifyResult,
} from '../lib/api'
import type { AppView } from '../lib/useApps'
import type { CoreStatus } from '../lib/useCore'
import { useAIStatus } from '../lib/useAIStatus'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '../components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '../components/ui/dialog'
import { Diff } from '../components/Diff'
import {
  CoveragePanel,
  EvidencePanel,
  LeadsPanel,
  PlanPanel,
  TeamStrip,
} from '../components/TeamPanels'
import { cn } from '../lib/utils'

const categoryLabel: Record<VantageCategory, string> = {
  headers: 'Response headers',
  cookies: 'Cookies',
  tls: 'TLS',
  cors: 'CORS',
  injection: 'Injection',
  redirect: 'Redirect',
  traversal: 'Path traversal',
  exposure: 'Exposed file',
  disclosure: 'Information disclosure',
  methods: 'HTTP methods',
  rate_limit: 'Rate limiting',
  client_secret: 'Secret in bundle',
  logic_in_client: 'Logic in client',
  sourcemap: 'Source map',
  endpoint_map: 'Endpoint map',
  prompt_leak: 'Prompt leak',
  debug_artifact: 'Debug artifact',
  authz: 'Access control',
  csrf: 'CSRF',
  ssrf: 'SSRF',
  jwt: 'JWT',
  host_header: 'Host header',
  graphql: 'GraphQL',
  mass_assignment: 'Mass assignment',
  stored_xss: 'Stored XSS',
  login: 'Login',
}

const severityTone: Record<VantageSeverity, string> = {
  critical: 'text-ember border-ember/50',
  high: 'text-ember border-ember/35',
  medium: 'text-gold border-gold/35',
  low: 'text-ash border-seam',
}

const severityLabel: Record<VantageSeverity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
}

// The agents that attack are the Red Team. The wire still says recon/surface/…
// (tests and the report contract use those), so the names live here, where a
// person reads them.
const agentLabel: Record<string, string> = {
  recon: 'Scout',
  surface: 'Profiler',
  probe: 'Prober',
  static: 'Cartographer',
  exploit: 'Exploiter',
  judge: 'Judge',
  done: 'Done',
}

/**
 * planOf reads the report's plan out of its JSON text.
 *
 * The report carries the plan as a string because it is a list the engine
 * produces and the tool consumes, and a malformed one must not break the screen.
 * A parse failure returns undefined, which hides the panel rather than crashing
 * the report.
 */
function planOf(report: VantageReport) {
  if (!report.plan) return undefined
  try {
    return JSON.parse(report.plan) as import('../lib/api').VantageFixPlan
  } catch {
    return undefined
  }
}

/**
 * OperatorFilter narrows the transcript to one operator's lines.
 *
 * A transcript of six agents is hard to follow when a reader is chasing one of
 * them. The buttons are built from the operators that actually spoke in this run,
 * so the strip never offers a filter that would show nothing - which is what a
 * hardcoded list does on a standard run where half the team never fired.
 */
function OperatorFilter({
  steps,
  value,
  onChange,
}: {
  steps: VantageStep[]
  value: string
  onChange: (v: string) => void
}) {
  const spoken = useMemo(() => {
    const seen = new Map<string, string>()
    for (const s of steps) {
      if (!seen.has(s.agent)) seen.set(s.agent, s.name ?? agentLabel[s.agent] ?? s.agent)
    }
    return [...seen.entries()]
  }, [steps])
  if (spoken.length < 2) return null

  return (
    <div className="mb-3 flex flex-wrap gap-1.5" role="group" aria-label="Filter by operator">
      <button
        type="button"
        aria-pressed={value === ''}
        onClick={() => onChange('')}
        className={cn(
          'rounded-md border px-2 py-0.5 text-[11px]',
          value === ''
            ? 'border-gold/50 bg-raised font-medium text-ivory'
            : 'border-seam text-ash hover:text-ivory',
        )}
      >
        Everyone
      </button>
      {spoken.map(([handle, name]) => (
        <button
          key={handle}
          type="button"
          aria-pressed={value === handle}
          onClick={() => onChange(handle)}
          className={cn(
            'rounded-md border px-2 py-0.5 text-[11px]',
            value === handle
              ? 'border-gold/50 bg-raised font-medium text-ivory'
              : 'border-seam text-ash hover:text-ivory',
          )}
        >
          {name}
        </button>
      ))}
    </div>
  )
}

/** One clause for the live announcement: "3 new, 1 fixed." */
function diffSentence(diff: VantageStatus['diff'] | undefined) {
  if (!diff) return ''
  const parts: string[] = []
  if (diff.new) parts.push(`${diff.new} new`)
  if (diff.fixed) parts.push(`${diff.fixed} fixed`)
  if (diff.reopened) parts.push(`${diff.reopened} reopened`)
  return parts.length > 0 ? ` ${parts.join(', ')}.` : ' Nothing changed.'
}

/** What this run changed, said once, above the summary. */
function DiffLine({ diff }: { diff: NonNullable<VantageStatus['diff']> }) {
  const quiet = diff.new === 0 && diff.fixed === 0 && diff.reopened === 0
  return (
    <p className="mt-4 flex flex-wrap items-center gap-2 border-t border-seam pt-4 text-xs text-ash">
      <span className="uppercase tracking-widest">Since the last run</span>
      {quiet ? (
        <span>nothing new, nothing closed</span>
      ) : (
        <>
          {diff.new > 0 && <Badge tone="gold">{diff.new} new</Badge>}
          {diff.reopened > 0 && <Badge tone="ember">{diff.reopened} reopened</Badge>}
          {diff.fixed > 0 && <Badge tone="verdigris">{diff.fixed} fixed</Badge>}
          {diff.open > 0 && <span>{diff.open} still open</span>}
        </>
      )}
    </p>
  )
}

/** How a row's life reads on the card. Only what this run observed. */
const statusLabel: Record<string, { text: string; tone: 'gold' | 'verdigris' | 'ember' | 'ash' }> = {
  new: { text: 'new this run', tone: 'gold' },
  reopened: { text: 'back again', tone: 'ember' },
  acknowledged: { text: 'known', tone: 'ash' },
  false_positive: { text: 'false positive', tone: 'ash' },
  fixed: { text: 'fixed', tone: 'verdigris' },
}

/** What each mode does, said as the attacker would. */
const modeLabel: Record<string, string> = {
  standard: 'Recon — what the app volunteers',
  deep: 'Exploit — what an attacker can prove',
  intrusive: 'Breach — what a copier can change',
}

function scoreTone(score: number) {
  if (score >= 80) return 'text-verdigris'
  if (score >= 50) return 'text-gold'
  return 'text-ember'
}

function whereOf(f: VantageFinding) {
  const l = f.location
  const place = l.file || l.url || ''
  const line = l.line ? `:${l.line}` : ''
  const param = l.param ? ` (${l.param})` : ''
  return place + line + param
}

/**
 * A target counts as local when its host is loopback or a private range.
 * The host is parsed and compared exactly: `127.0.0.1.nip.io` is a public name
 * that merely contains a loopback address, and consent must not be pre-ticked.
 */
function isLocalTarget(target: string) {
  const t = target.trim()
  if (!t) return true
  if (t.startsWith('/') || t.startsWith('~')) return true // a source folder
  let host: string
  try {
    host = new URL(t.includes('://') ? t : `http://${t}`).hostname.toLowerCase()
  } catch {
    return false
  }
  if (host === 'localhost' || host === '::1' || host === '[::1]') return true
  if (host === '127.0.0.1' || host === '0.0.0.0') return true
  if (/^127\./.test(host)) return true
  if (/^10\./.test(host)) return true
  if (/^192\.168\./.test(host)) return true
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(host)) return true
  if (/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(host)) return true // CGNAT
  return host.endsWith('.localhost')
}

function duration(ms: number) {
  if (!Number.isFinite(ms) || ms <= 0) return ''
  if (ms < 1000) return `${Math.round(ms)} ms`
  return `${(ms / 1000).toFixed(1)} s`
}

function when(iso: string) {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

function messageOf(e: unknown) {
  const err = e as { status?: number; message?: string } | null
  const text = err?.message?.trim() || 'The core did not answer.'
  if (err?.status === 404) return `${text} This core build has no Vantage route yet.`
  return text
}

export function Vantage({ apps, status }: { apps: AppView[]; status: CoreStatus }) {
  const [selected, setSelected] = useState<number | null>(apps[0]?.id ?? null)
  const [running, setRunning] = useState(false)
  const [runId, setRunId] = useState<string | null>(null)
  const [steps, setSteps] = useState<VantageStep[]>([])
  const [report, setReport] = useState<VantageReport | null>(null)
  const [error, setError] = useState<string | null>(null)
  /** A finished run whose report could not be stored: a warning, not a failure. */
  const [warning, setWarning] = useState<string | null>(null)
  const [history, setHistory] = useState<VantageRunSummary[]>([])
  /** The app the picker is on right now, for a request that may resolve late. */
  const selectedRef = useRef<number | null>(null)
  /** What this run changed: new, still open, proved gone. */
  const [diff, setDiff] = useState<VantageStatus['diff'] | null>(null)
  const [announcement, setAnnouncement] = useState('')
  const [consent, setConsent] = useState(true)
  const [aiOn, setAiOn] = useState(false)
  const [deep, setDeep] = useState(false)
  const [intrusive, setIntrusive] = useState(false)
  /** Load the app in a real browser: the only way to see a single-page app. */
  const [browser, setBrowser] = useState(false)
  const [fixOpen, setFixOpen] = useState(false)
  /** Which operator's lines the transcript shows: "" is everyone. */
  const [agentFilter, setAgentFilter] = useState('')

  const ai = useAIStatus(status)
  const app = apps.find((a) => a.id === selected)
  const local = app ? isLocalTarget(app.url || app.target) : true

  useEffect(() => {
    if (selected === null && apps.length > 0) setSelected(apps[0].id)
  }, [apps, selected])

  // The ref follows the picker in the same commit as the state, so a late
  // response compares against what the operator sees.
  useEffect(() => {
    selectedRef.current = selected
  }, [selected])

  // A report and its transcript belong to one app: switching starts clean.
  useEffect(() => {
    setReport(null)
    setSteps([])
    setRunId(null)
    setRunning(false)
    setError(null)
    setWarning(null)
    setHistory([])
    setDiff(null)
    setAgentFilter('')
  }, [selected])

  // A public target starts un-authorized: the box is the operator's word.
  // Deps are primitives, because the app list is re-fetched every few seconds
  // and a new array must not reset a run that is still going.
  useEffect(() => {
    setConsent(local)
  }, [selected, local])

  // Deep checks are active exploitation; the authorization box is what makes
  // them allowed, so turning it off turns them off.
  useEffect(() => {
    if (!consent) setDeep(false)
  }, [consent])

  // Controlled writes sit on top of deep, and the authorization is what allows
  // either. Turning either off turns the writes off.
  useEffect(() => {
    if (!deep || !consent) setIntrusive(false)
  }, [deep, consent])

  const loadHistory = useCallback(async () => {
    if (selected === null || status !== 'online') return
    // The app that asked. A response that arrives after the operator moved on is
    // about a different app, and writing it would show one app's runs under
    // another's name while the API was answering correctly all along.
    const wanted = selected
    try {
      const runs = await api.vantageRuns(wanted, 8)
      setHistory((prev) => (wanted === selectedRef.current ? runs : prev))
    } catch {
      setHistory((prev) => (wanted === selectedRef.current ? [] : prev))
    }
  }, [selected, status])

  useEffect(() => {
    void loadHistory()
  }, [loadHistory])

  // Poll the run while it is going. Steps arrive as the agents finish; the
  // report arrives once, at the end.
  useEffect(() => {
    if (!runId || !running) return
    let alive = true
    const tick = async () => {
      try {
        const st = await api.vantageStatus(runId)
        if (!alive) return
        setSteps(st.steps)
        if (st.status !== 'running') {
          setRunning(false)
          setDiff(st.diff ?? null)
          if (st.report) setReport(st.report)
          // A run whose report exists is complete; a failed save is a warning.
          if (st.error && !st.report) setError(st.error)
          else setWarning(st.warning ?? null)
          setAnnouncement(
            st.report
              ? `Simulation complete: ${st.report.findings.length} finding(s), score ${st.report.score} out of 100.${diffSentence(st.diff)}`
              : 'The simulation stopped.',
          )
          void loadHistory()
        }
      } catch (e) {
        if (!alive) return
        setRunning(false)
        setError(messageOf(e))
      }
    }
    void tick()
    const timer = window.setInterval(() => void tick(), 700)
    return () => {
      alive = false
      window.clearInterval(timer)
    }
  }, [runId, running, loadHistory])

  async function start() {
    if (selected === null || running) return
    setRunning(true)
    setError(null)
    setReport(null)
    setSteps([])
    setRunId(null)
    setDiff(null)
    setAnnouncement('Simulation started. The agents are working.')
    try {
      const st = await api.vantageRun(selected, { ai: aiOn, consent, deep, intrusive, browser })
      setRunId(st.id)
      setSteps(st.steps)
      if (st.status !== 'running' && st.report) {
        setReport(st.report)
        setDiff(st.diff ?? null)
        setRunning(false)
      }
    } catch (e) {
      setRunning(false)
      setError(messageOf(e))
    }
  }

  async function openRun(id: number) {
    setError(null)
    setRunning(false)
    setRunId(null)
    setSteps([])
    setReport(null)
    setDiff(null)
    try {
      const st = await api.vantageStatus(String(id))
      setSteps(st.steps)
      setReport(st.report ?? null)
      setDiff(st.diff ?? null)
      setRunId(st.id)
    } catch (e) {
      setError(messageOf(e))
    }
  }

  const autofixable = useMemo(
    () => (report?.findings ?? []).filter((f) => f.autofix).length,
    [report],
  )
  const canPatch = Boolean(app?.root) && autofixable > 0

  return (
    <>
      <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="max-w-2xl text-sm text-ash">
            Your own red team, on call. Six agents map the app, probe it, and hand back every
            weakness they can prove — with the fix, and a button that applies the ones your source
            folder can take.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <label className="flex items-center gap-1.5 text-xs text-ash">
            <input
              type="checkbox"
              className="accent-gold"
              checked={deep}
              disabled={running || !consent}
              onChange={(e) => setDeep(e.target.checked)}
            />
            Exploit
          </label>
          <label
            className="flex items-center gap-1.5 text-xs text-ash"
            title="Load the app in headless Chromium and test the endpoints its own code calls. A single-page app has no other surface to see."
          >
            <input
              type="checkbox"
              className="accent-gold"
              checked={browser}
              disabled={running}
              onChange={(e) => setBrowser(e.target.checked)}
            />
            Run in browser
          </label>
          <label className="flex items-center gap-1.5 text-xs text-ash">
            <input
              type="checkbox"
              className="accent-gold"
              checked={intrusive}
              disabled={running || !deep || !consent}
              onChange={(e) => setIntrusive(e.target.checked)}
            />
            Breach
          </label>
          {ai.state === 'ready' && ai.ai.configured && (
            <label className="flex items-center gap-1.5 text-xs text-ash">
              <input
                type="checkbox"
                className="accent-gold"
                checked={aiOn}
                disabled={running}
                onChange={(e) => setAiOn(e.target.checked)}
              />
              AI remediation plan
            </label>
          )}
          <Button
            variant="primary"
            onClick={() => void start()}
            disabled={status !== 'online' || selected === null || running}
          >
            {running ? 'Working…' : 'Send the red team'}
          </Button>
        </div>
      </div>

      <p role="status" className="sr-only">
        {announcement}
      </p>

      {apps.length === 0 && (
        <Card className="py-10 text-center">
          <CardTitle className="text-base">Nothing to test yet</CardTitle>
          <CardBody className="mx-auto mt-2 max-w-md">
            Add an app on the Apps screen first. A link is enough for the live attack; add the
            source folder too when you want Vantage to patch what it finds.
          </CardBody>
        </Card>
      )}

      {apps.length > 0 && (
        <>
          <SessionPanel app={app ?? null} status={status} onRunWithSession={running} />

          <OwnershipPanel app={app ?? null} status={status} />

          <div className="mb-4 flex flex-wrap gap-2" role="group" aria-label="App to test">
            {apps.map((a) => (
              <button
                key={a.id}
                type="button"
                aria-pressed={a.id === selected}
                disabled={running}
                onClick={() => setSelected(a.id)}
                className={cn(
                  'rounded-md border px-3 py-1.5 text-xs disabled:opacity-60',
                  a.id === selected
                    ? 'border-gold/50 bg-raised font-medium text-ivory'
                    : 'border-seam text-ash hover:text-ivory',
                )}
              >
                {a.id === selected && (
                  <span aria-hidden className="mr-1.5 text-gold">
                    ✓
                  </span>
                )}
                {a.name}
                <span className="ml-2 text-ash">{a.kindLabel}</span>
              </button>
            ))}
          </div>

          <Card className="mb-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="min-w-0 space-y-1">
                <p className="text-xs uppercase tracking-widest text-ash">Target</p>
                {app?.url ? (
                  <p className="truncate font-mono text-xs text-ivory" title={app.url}>
                    <span className="mr-2 text-ash">live</span>
                    {app.url}
                  </p>
                ) : null}
                {app?.root ? (
                  <p className="truncate font-mono text-xs text-ivory" title={app.root}>
                    <span className="mr-2 text-ash">source</span>
                    {app.root}
                  </p>
                ) : null}
                {!app?.url && !app?.root && (
                  <p className="font-mono text-xs text-ash">no address</p>
                )}
              </div>
              <label className="flex max-w-sm items-start gap-2 text-xs text-ash">
                <input
                  type="checkbox"
                  className="mt-0.5 accent-gold"
                  checked={consent}
                  disabled={running}
                  onChange={(e) => setConsent(e.target.checked)}
                />
                <span>
                  I own this target and authorize read-only attack probes against it.
                  {!local && (
                    <span className="mt-1 block text-gold">
                      Public address: the core must also run with SENTINEL_VANTAGE_ALLOW_REMOTE=1.
                    </span>
                  )}
                </span>
              </label>
            </div>
            <p className="mt-3 border-t border-seam pt-3 text-xs leading-snug text-ash">
              {intrusive ? (
                <>
                  Controlled writes creates one or two records tagged{' '}
                  <span className="font-mono">vantage-…</span> through the app&apos;s own create
                  endpoints, proves mass assignment or stored XSS, and deletes them again. It
                  never writes where no DELETE route exists, and never tries a real password.
                </>
              ) : deep ? (
                <>
                  Deep mode also runs forced browsing, object enumeration, an SSRF callback,
                  boolean SQL checks, JWT analysis, GraphQL introspection and CRLF injection —
                  up to ~220 requests. It is still read-only: the only side effect is a test
                  request on the target's own server.
                </>
              ) : (
                <>
                  A standard run sends about 30–40 requests: the page, its scripts, well-known
                  files like <span className="font-mono">/.git/HEAD</span>, and a handful of
                  parameter probes. Deep mode attacks harder.
                </>
              )}
            </p>
          </Card>

          {error && (
            <div
              role="alert"
              className="mb-4 rounded-md border border-ember/40 bg-basalt px-4 py-3 text-sm text-ember"
            >
              <p className="font-medium">The simulation did not finish.</p>
              <p className="mt-1 break-words">{error}</p>
            </div>
          )}

          {warning && (
            <div
              role="status"
              className="mb-4 rounded-md border border-gold/40 bg-basalt px-4 py-3 text-sm text-gold"
            >
              <p className="break-words">{warning}</p>
              <p className="mt-1 text-xs text-ash">
                The report below is complete; it just will not appear under Previous runs.
              </p>
            </div>
          )}

          {(steps.length > 0 || running) && (
            <Card className="mb-4">
              <CardHeader>
                <CardTitle>Agent transcript</CardTitle>
                <Badge tone={running ? 'gold' : report ? 'verdigris' : 'ash'}>
                  {running ? 'running' : report ? 'complete' : 'stopped'}
                </Badge>
              </CardHeader>
              <OperatorFilter steps={steps} value={agentFilter} onChange={setAgentFilter} />
              <ol className="space-y-2" aria-label="Agent steps">
                {steps
                  .map((s, i) => ({ s, i }))
                  .filter(({ s }) => agentFilter === '' || s.agent === agentFilter)
                  .map(({ s, i }) => (
                  <li key={`${s.agent}-${s.at}-${i}`} className="flex gap-3 text-sm">
                    <span
                      className={cn(
                        'mt-1.5 size-1.5 shrink-0 rounded-full',
                        running && i === steps.length - 1 ? 'bg-ember' : 'bg-gold/60',
                      )}
                      aria-hidden
                    />
                    <div className="min-w-0">
                      <p className="text-ivory">
                        <span className="text-[11px] uppercase tracking-wider text-gold/80">
                          {s.name ?? agentLabel[s.agent] ?? s.agent}
                        </span>{' '}
                        {s.title}
                        {s.findings > 0 && (
                          <span className="ml-2 text-xs text-ember">
                            {s.findings} finding{s.findings === 1 ? '' : 's'}
                          </span>
                        )}
                      </p>
                      {s.detail && <p className="mt-0.5 break-words text-xs text-ash">{s.detail}</p>}
                    </div>
                  </li>
                ))}
                {running && (
                  <li className="flex items-center gap-3 text-sm text-ash">
                    <span className="mt-0.5 size-1.5 shrink-0 animate-pulse rounded-full bg-ember" aria-hidden />
                    working…
                  </li>
                )}
              </ol>
            </Card>
          )}

          {report && (
            <ReportView
              report={report}
              appId={selected ?? 0}
              runId={runId}
              canPatch={canPatch}
              autofixable={autofixable}
              diff={diff}
              hasRoot={Boolean(app?.root)}
              onFixAll={() => setFixOpen(true)}
            />
          )}

          {history.length > 0 && (
            <Card className="mt-4">
              <CardHeader>
                <CardTitle>Previous runs</CardTitle>
                <span className="text-xs text-ash">{history.length} stored</span>
              </CardHeader>
              <ul className="divide-y divide-seam">
                {history.map((h) => (
                  <li key={h.id}>
                    <button
                      type="button"
                      disabled={running}
                      onClick={() => void openRun(h.id)}
                      className="flex w-full items-center justify-between gap-3 py-2 text-left text-xs hover:text-ivory disabled:opacity-60"
                    >
                      <span className="text-ash">{when(h.created)}</span>
                      <span className="truncate font-mono text-ivory/80">{h.target}</span>
                      <span className={cn('font-mono', scoreTone(h.score))}>{h.score}/100</span>
                      <span className="text-ash">
                        {h.findings} finding{h.findings === 1 ? '' : 's'}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            </Card>
          )}
        </>
      )}

      {app && runId && (
        <FixAllDialog
          open={fixOpen}
          onOpenChange={setFixOpen}
          appId={app.id}
          runId={runId}
          canBranch={Boolean(app.root)}
          count={autofixable}
        />
      )}
    </>
  )
}

/**
 * SessionPanel is the credential a run sends when the app is behind a login.
 *
 * It is a panel and not a field because the value must never come back: the
 * core answers "this app has a session" and "in which header", and the only
 * thing this can do with a value is send a new one or forget the old one.
 */
function SessionPanel({
  app,
  status,
  onRunWithSession,
}: {
  app: AppView | null
  status: CoreStatus
  onRunWithSession: boolean
}) {
  const [hasAuth, setHasAuth] = useState(false)
  const [meta, setMeta] = useState<VantageAuthMeta[]>([])
  const [backend, setBackend] = useState('')
  const [available, setAvailable] = useState(true)
  const [reason, setReason] = useState('')
  const [slot, setSlot] = useState<'cookie' | 'bearer'>('cookie')
  const [value, setValue] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [note, setNote] = useState('')
  const [open, setOpen] = useState(false)

  const load = useCallback(async () => {
    if (!app || status !== 'online') {
      setHasAuth(false)
      setMeta([])
      return
    }
    try {
      const view = await api.vantageAuthFor(app.id)
      setHasAuth(view.hasAuth)
      setMeta(view.slots ?? [])
      setBackend(view.backend ?? '')
      setAvailable(true)
    } catch (e) {
      // A core older than the route, or a machine with no vault: the panel just
      // does not offer what it cannot do.
      setAvailable(false)
      setReason(messageOf(e))
      setHasAuth(false)
      setMeta([])
    }
  }, [app, status])

  useEffect(() => {
    void load()
  }, [load])

  async function save() {
    if (!app || busy) return
    setBusy(true)
    setError(null)
    setNote('')
    try {
      await api.vantageSetAuth(app.id, { slot, value })
      setValue('')
      setNote(slot === 'cookie' ? 'Cookie saved on this machine.' : 'Bearer token saved on this machine.')
      await load()
    } catch (e) {
      setError(messageOf(e))
    } finally {
      setBusy(false)
    }
  }

  async function forget() {
    if (!app || busy) return
    setBusy(true)
    setError(null)
    setNote('')
    try {
      await api.vantageClearAuth(app.id)
      setNote('Session forgotten. Runs are anonymous again.')
      await load()
    } catch (e) {
      setError(messageOf(e))
    } finally {
      setBusy(false)
    }
  }

  if (!app || !available) return null

  return (
    <Card className="mb-4">
      <CardHeader>
        <CardTitle>Session</CardTitle>
        <Badge tone={hasAuth ? 'verdigris' : 'ash'}>{hasAuth ? 'signed in' : 'anonymous'}</Badge>
      </CardHeader>

      <p className="mt-1 text-xs leading-snug text-ash">
        {hasAuth
          ? 'Every run of this app sends this credential, so the checks reach what is behind the login. The value stays in your OS keyring and never comes back to this screen.'
          : 'An app with a login is only tested from the front door. Add the session your own browser has, and the run reaches the pages behind it.'}
      </p>

      <div className="mt-3 flex flex-wrap items-center gap-2 text-[11px] text-ash">
        {meta.map((m) => (
          <Badge key={m.slot} tone="gold">
            {m.slot} · {m.header ?? (m.slot === 'bearer' ? 'Authorization' : 'Cookie')}
            {m.updatedAt ? ` · set ${when(m.updatedAt)}` : ''}
          </Badge>
        ))}
        {backend && <span>stored in the {backend === 'keyring' ? 'OS keyring' : 'vault file (0600)'}</span>}
      </div>

      <div className="mt-3 flex flex-wrap items-end gap-2">
        <label className="flex items-center gap-1.5 text-xs text-ash">
          <span className="uppercase tracking-widest">In</span>
          <select
            className="rounded border border-seam bg-basalt px-2 py-1 text-xs text-ivory"
            value={slot}
            disabled={busy || onRunWithSession}
            onChange={(e) => setSlot(e.target.value as 'cookie' | 'bearer')}
          >
            <option value="cookie">Cookie</option>
            <option value="bearer">Authorization: Bearer</option>
          </select>
        </label>
        <label className="min-w-0 flex-1">
          <span className="sr-only">
            {slot === 'cookie' ? 'Cookie header value' : 'Bearer token'}
          </span>
          <input
            type={open || slot === 'bearer' ? 'text' : 'password'}
            className="w-full rounded border border-seam bg-basalt px-2 py-1 font-mono text-xs text-ivory"
            placeholder={slot === 'cookie' ? 'sid=…' : 'Bearer …'}
            value={value}
            disabled={busy || onRunWithSession}
            autoComplete="off"
            onChange={(e) => setValue(e.target.value)}
          />
        </label>
        <Button variant="secondary" size="sm" onClick={() => void save()} disabled={busy || !value.trim()} loading={busy}>
          Save
        </Button>
        {hasAuth && (
          <Button variant="ghost" size="sm" onClick={() => void forget()} disabled={busy} loading={busy}>
            Forget
          </Button>
        )}
        <button
          type="button"
          className="text-[11px] text-ash underline-offset-2 hover:text-ivory hover:underline"
          onClick={() => setOpen((v) => !v)}
        >
          {open ? 'hide value' : 'show value'}
        </button>
      </div>

      {error && <p className="mt-2 text-xs text-ember">{error}</p>}
      {note && <p className="mt-2 text-xs text-verdigris">{note}</p>}
      {!available && reason && <p className="mt-2 text-xs text-ash">{reason}</p>}
    </Card>
  )
}

/**
 * OwnershipPanel is the proof that a public target is the operator's.
 *
 * A loopback or private address needs nothing: reaching it already means being
 * on that machine. A public one needs a token published where only its owner
 * can write, and until the proof is found a run is refused — which is the whole
 * point, because "I promise it's mine" is what a stranger would say too.
 */
function OwnershipPanel({ app, status }: { app: AppView | null; status: CoreStatus }) {
  const [view, setView] = useState<VantageOwnership | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [copied, setCopied] = useState('')

  const load = useCallback(async () => {
    if (!app || status !== 'online') {
      setView(null)
      return
    }
    try {
      setView(await api.vantageOwnership(app.id))
      setError(null)
    } catch (e) {
      setView(null)
      setError(messageOf(e))
    }
  }, [app, status])

  useEffect(() => {
    void load()
  }, [load])

  async function mint() {
    if (!app || busy) return
    setBusy(true)
    setError(null)
    try {
      setView(await api.vantageMintOwnership(app.id))
    } catch (e) {
      setError(messageOf(e))
    } finally {
      setBusy(false)
    }
  }

  async function copy(text: string, what: string) {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(what)
      window.setTimeout(() => setCopied(''), 1500)
    } catch {
      setError('the clipboard is not available; select the text and copy it')
    }
  }

  // A private target needs no proof, so there is nothing to show and nothing to
  // explain: the panel stays out of the way.
  if (!view || view.needsProof === false) return null

  return (
    <Card className="mb-4">
      <CardHeader>
        <CardTitle>Ownership</CardTitle>
        <Badge tone={view.verified ? 'verdigris' : 'ember'}>
          {view.verified ? 'proved' : 'not proved'}
        </Badge>
      </CardHeader>

      <p className="mt-1 text-xs leading-snug text-ash">
        {view.verified
          ? view.reason
          : 'A public address has to prove it is yours before a run will touch it. Publish the token below, then check again — the same proof Google Search Console asks for.'}
      </p>

      {!view.verified && view.token && (
        <>
          <div className="mt-3 space-y-2 text-xs">
            <div className="rounded border border-seam bg-basalt px-3 py-2">
              <p className="text-[10px] uppercase tracking-widest text-ash">Token</p>
              <p className="mt-0.5 flex items-center gap-2 font-mono text-ivory">
                <span className="break-all">{view.token}</span>
                <button
                  type="button"
                  className="shrink-0 text-[11px] text-gold underline-offset-2 hover:underline"
                  onClick={() => void copy(view.token!, 'token')}
                >
                  {copied === 'token' ? 'copied' : 'copy'}
                </button>
              </p>
            </div>
            <div className="rounded border border-seam bg-basalt px-3 py-2">
              <p className="text-[10px] uppercase tracking-widest text-ash">
                File · {view.filePath}
              </p>
              <pre className="mt-1 overflow-x-auto font-mono text-[11px] text-ivory/85">{view.fileBody}</pre>
            </div>
            <div className="rounded border border-seam bg-basalt px-3 py-2">
              <p className="text-[10px] uppercase tracking-widest text-ash">
                or DNS · TXT {view.dnsName}
              </p>
              <pre className="mt-1 overflow-x-auto font-mono text-[11px] text-ivory/85">{view.dnsValue}</pre>
            </div>
          </div>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            <Button variant="secondary" size="sm" onClick={() => void load()} disabled={busy}>
              Check the proof
            </Button>
            {view.reason && !view.verified && <p className="text-xs text-ash">{view.reason}</p>}
          </div>
        </>
      )}

      {!view.verified && !view.token && (
        <div className="mt-3">
          <Button variant="secondary" size="sm" onClick={() => void mint()} loading={busy}>
            Create the token
          </Button>
        </div>
      )}

      {error && <p className="mt-2 text-xs text-ember">{error}</p>}
    </Card>
  )
}

function ReportView({
  report,
  appId,
  runId,
  canPatch,
  autofixable,
  diff,
  hasRoot,
  onFixAll,
}: {
  report: VantageReport
  appId: number
  /** The live id, so the report link reaches the run's own document. */
  runId: string | null
  canPatch: boolean
  autofixable: number
  diff: VantageStatus['diff'] | null
  hasRoot: boolean
  onFixAll: () => void
}) {
  const counts = report.findings.reduce(
    (acc, f) => ({ ...acc, [f.severity]: (acc[f.severity] ?? 0) + 1 }),
    {} as Partial<Record<VantageSeverity, number>>,
  )

  return (
    <div className="space-y-4">
      <Card>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <p className="text-xs uppercase tracking-widest text-ash">Security score</p>
            <p className={cn('font-display text-4xl', scoreTone(report.score))}>
              {report.score}
              <span className="ml-1 text-base text-ash">/100</span>
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {(['critical', 'high', 'medium', 'low'] as const).map((s) =>
              counts[s] ? (
                <Badge key={s} tone={s === 'critical' || s === 'high' ? 'ember' : s === 'medium' ? 'gold' : 'ash'}>
                  {counts[s]} {severityLabel[s].toLowerCase()}
                </Badge>
              ) : null,
            )}
          </div>
          <div className="text-right text-xs text-ash">
            <p>
              {report.requests} request{report.requests === 1 ? '' : 's'} · {duration(report.duration / 1e6)}
            </p>
            <p className="mt-0.5">
              {modeLabel[report.mode ?? 'standard'] ?? report.mode}{' '}
              ·{' '}
              {report.kind === 'url+folder' ? 'live app + source' : report.kind}
            </p>
            {report.session && (
              <p className="mt-0.5">
                session sent in {report.session}
                {report.sessionRejected ? ' — refused' : ''}
              </p>
            )}
            {report.model && <p className="mt-0.5">plan by {report.model}</p>}
          </div>
        </div>

        {report.sessionRejected && (
        <p className="mt-4 border border-ember/40 px-3 py-2 text-xs leading-snug text-ember">
          The app answered 401/403 to the {report.session} you supplied, so this run tested the
          logged-out app. The session may have expired, or it may belong to the other slot.
        </p>
      )}

      {diff && <DiffLine diff={diff} />}

        <p className="mt-4 border-t border-seam pt-4 text-sm leading-relaxed text-ivory/85">
          {report.summary}
        </p>

        <div className="mt-4 flex flex-wrap items-center gap-3">
          <Button variant="primary" onClick={onFixAll} disabled={!canPatch}>
            Fix all{autofixable ? ` ${autofixable}` : ''}
          </Button>
          {runId && appId > 0 && (
            <a
              className="btn-fill inline-flex h-9 items-center rounded border border-seam px-4 text-xs text-ivory [--btn-fill:color-mix(in_oklab,var(--color-gold)_14%,transparent)]"
              href={api.vantageReportUrl(appId, runId)}
              download
            >
              Download report
            </a>
          )}
          <p className="text-xs text-ash">
            {!hasRoot
              ? 'This app has no source folder, so Vantage can only explain the fixes. Add the folder to patch it.'
              : autofixable === 0
                ? 'No finding in this run has a patch Vantage can build. The fixes below are still yours to make.'
                : 'Reviews every patch before anything is written, then commits the batch on a branch or in place.'}
          </p>
        </div>
      </Card>

      <TeamStrip team={report.team} roster={report.roster} />
      <PlanPanel plan={planOf(report)} />
      <CoveragePanel coverage={report.coverage} />
      <LeadsPanel leads={report.leads} roster={report.roster} />

      {report.findings.length === 0 && (
        <Card>
          <CardTitle>Nothing was proved</CardTitle>
          <CardBody className="mt-1">
            No header, cookie, exposure or input check produced evidence. That is a result, not a
            promise: this run tested a fixed list of weaknesses.
          </CardBody>
        </Card>
      )}

      {report.findings.map((f) => (
        <FindingCard key={f.id} finding={f} />
      ))}

      <FindingsHistory appId={appId} reportVersion={report.finished} />

      {report.notes && report.notes.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Notes</CardTitle>
          </CardHeader>
          <ul className="space-y-1 text-xs text-ash">
            {report.notes.map((n, i) => (
              <li key={i} className="break-words">
                {n}
              </li>
            ))}
          </ul>
        </Card>
      )}
    </div>
  )
}

/** The filters on the lifetime list, in the order an operator triages. */
const historyFilters = [
  { key: 'open', label: 'Open' },
  { key: 'fixed', label: 'Fixed' },
  { key: 'false_positive', label: 'Set aside' },
  { key: '', label: 'All' },
] as const

/**
 * FindingsHistory is the app's weaknesses over time, not one run's snapshot:
 * the same row survives a rescan, keeps the operator's decision, and says when
 * it was first and last proved. This is what a fix is confirmed against.
 */
function FindingsHistory({ appId, reportVersion }: { appId: number; reportVersion: string }) {
  const [filter, setFilter] = useState<string>('open')
  const [rows, setRows] = useState<VantageFindingRow[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState<number | null>(null)
  const [verifying, setVerifying] = useState(false)
  const [verified, setVerified] = useState<VantageVerifyResult | null>(null)
  const [verifyError, setVerifyError] = useState<string | null>(null)

  const load = useCallback(async () => {
    if (!appId) return
    setLoading(true)
    try {
      setRows(await api.vantageFindings(appId, filter))
      setError(null)
    } catch (e) {
      // A core older than the route has no lifetime list; the report still works.
      setRows([])
      setError(messageOf(e))
    } finally {
      setLoading(false)
    }
  }, [appId, filter])

  useEffect(() => {
    void load()
  }, [load, reportVersion])

  // Verify re-runs the checks behind every open finding and answers which fixes
  // hold. It is the loop the product was missing: "I fixed it" becomes "Vantage
  // proves it".
  async function verify() {
    if (verifying) return
    setVerifying(true)
    setVerifyError(null)
    setVerified(null)
    try {
      const res = await api.vantageVerify(appId)
      setVerified(res)
      await load()
    } catch (e) {
      setVerifyError(messageOf(e))
    } finally {
      setVerifying(false)
    }
  }

  async function decide(row: VantageFindingRow, status: 'acknowledged' | 'fixed' | 'false_positive' | 'open') {
    setBusy(row.id)
    try {
      await api.vantageSetFindingStatus(appId, row.id, status)
      await load()
    } catch (e) {
      setError(messageOf(e))
    } finally {
      setBusy(null)
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Findings on this app</CardTitle>
        <Badge tone={loading ? 'gold' : 'ash'}>
          {loading ? 'reading' : `${rows.length} shown`}
        </Badge>
      </CardHeader>

      <p className="mt-1 text-xs leading-snug text-ash">
        One row per weakness, whatever run proved it. A rescan updates it instead of starting
        over, and a finding a run could not have looked for stays open rather than becoming
        &ldquo;fixed&rdquo; by accident.
      </p>

      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button variant="secondary" size="sm" onClick={() => void verify()} disabled={verifying} loading={verifying}>
          Verify fixes
        </Button>
        <p className="text-xs text-ash">
          Re-runs the checks behind every open finding and says which ones it can no longer prove.
        </p>
      </div>

      {verified && (
        <p className="mt-2 border border-verdigris/30 px-3 py-2 text-xs text-verdigris">
          {verified.summary}{' '}
          <span className="text-ash">
            ({verified.requests} request{verified.requests === 1 ? '' : 's'}, {verified.mode})
          </span>
        </p>
      )}
      {verifyError && <p className="mt-2 text-xs text-ember">{verifyError}</p>}

      <div className="mt-3 flex flex-wrap gap-1.5" role="group" aria-label="Filter findings">
        {historyFilters.map((f) => (
          <button
            key={f.key || 'all'}
            type="button"
            aria-pressed={filter === f.key}
            onClick={() => {
              setFilter(f.key)
              setVerified(null)
              setVerifyError(null)
            }}
            className={cn(
              'rounded-md border px-2.5 py-1 text-xs',
              filter === f.key
                ? 'border-gold/50 bg-raised font-medium text-ivory'
                : 'border-seam text-ash hover:text-ivory',
            )}
          >
            {f.label}
          </button>
        ))}
      </div>

      {error && <p className="mt-3 text-xs text-ember">{error}</p>}
      {!error && rows.length === 0 && !loading && (
        <p className="mt-3 text-xs text-ash">
          {filter === 'fixed'
            ? 'Nothing has been proved fixed yet. Run again after a fix and Vantage will close what is gone.'
            : 'Nothing in this filter.'}
        </p>
      )}

      <ul className="mt-3 divide-y divide-seam">
        {rows.map((r) => (
          <li key={r.id} className="flex flex-wrap items-start gap-3 py-2.5 text-sm">
            <span className={cn('mt-0.5 rounded-full border px-2 py-0.5 text-[11px]', severityTone[r.severity])}>
              {severityLabel[r.severity]}
            </span>
            <div className="min-w-0 flex-1">
              <p className="text-ivory">
                {r.title}
                {r.reopened && <Badge tone="ember" className="ml-2">back again</Badge>}
                {r.verdict === 'closed' && (
                  <Badge tone="verdigris" className="ml-2">
                    fix proven
                  </Badge>
                )}
                {r.verdict === 'still_open' && r.status === 'fixed' && (
                  <Badge tone="ember" className="ml-2">
                    marked fixed, still provable
                  </Badge>
                )}
              </p>
              <p className="mt-0.5 break-words font-mono text-[11px] text-ash">{r.location}</p>
              <p className="mt-0.5 text-[11px] text-ash">
                first seen {when(r.firstSeen)} · last {when(r.lastSeen)}
                {r.resolved
                  ? ` · was fixed ${when(r.resolved)}${r.reopened ? ', back since' : ''}`
                  : ''}
              </p>
            </div>
            <div className="flex shrink-0 flex-wrap gap-1.5">
              {r.status !== 'fixed' && (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => void decide(r, 'fixed')}
                  disabled={busy === r.id}
                  aria-label={`Mark ${r.title} fixed`}
                >
                  Fixed
                </Button>
              )}
              {r.status !== 'false_positive' && (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => void decide(r, 'false_positive')}
                  disabled={busy === r.id}
                  aria-label={`Set ${r.title} aside as a false positive`}
                >
                  Set aside
                </Button>
              )}
              {r.status !== 'open' && (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => void decide(r, 'open')}
                  disabled={busy === r.id}
                  aria-label={`Reopen ${r.title}`}
                >
                  Reopen
                </Button>
              )}
            </div>
          </li>
        ))}
      </ul>
    </Card>
  )
}

function FindingCard({ finding: f }: { finding: VantageFinding }) {
  return (
    <details className="group rounded-lg border border-seam bg-basalt/80 px-5 py-4">
      <summary className="flex cursor-pointer flex-wrap items-center gap-3 marker:content-none">
        <span className={cn('rounded-full border px-2 py-0.5 text-[11px] font-medium', severityTone[f.severity])}>
          {severityLabel[f.severity]}
        </span>
        <span className="min-w-0 flex-1 text-sm text-ivory">{f.title}</span>
        <span className="text-[11px] uppercase tracking-wider text-ash">
          {categoryLabel[f.category] ?? f.category}
        </span>
        <span className="font-mono text-[11px] text-ash">{f.id}</span>
        <span aria-hidden className="text-ash group-open:rotate-180">
          ▾
        </span>
      </summary>

      <div className="mt-3 space-y-3 border-t border-seam pt-3 text-sm">
        <p className="break-words font-mono text-[11px] text-ash">{whereOf(f)}</p>
        <div>
          <p className="text-xs uppercase tracking-widest text-ash">Evidence</p>
          <p className="mt-0.5 break-words font-mono text-xs text-ivory/85">{f.evidence}</p>
        </div>
        <div>
          <p className="text-xs uppercase tracking-widest text-ash">Why it matters</p>
          <p className="mt-0.5 text-ivory/80">{f.impact}</p>
        </div>
        <div>
          <p className="text-xs uppercase tracking-widest text-ash">Fix</p>
          <p className="mt-0.5 text-ivory/80">{f.fix}</p>
        </div>
        <EvidencePanel evidence={f.proof} />
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-ash">
          {f.status && statusLabel[f.status] && (
            <Badge tone={statusLabel[f.status].tone}>{statusLabel[f.status].text}</Badge>
          )}
          <Badge tone={f.confidence === 'confirmed' ? 'verdigris' : 'ash'}>{f.confidence}</Badge>
          {f.cwe && <span className="font-mono">{f.cwe}</span>}
          {f.autofix && <Badge tone="gold">one-click fix</Badge>}
        </div>
      </div>
    </details>
  )
}

function FixAllDialog({
  open,
  onOpenChange,
  appId,
  runId,
  canBranch,
  count,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  appId: number
  runId: string
  canBranch: boolean
  count: number
}) {
  const [fixes, setFixes] = useState<VantageFix[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  /** A finished run whose report could not be stored: a warning, not a failure. */
  const [warning, setWarning] = useState<string | null>(null)
  const [applying, setApplying] = useState(false)
  const [result, setResult] = useState<VantageFixResult | null>(null)
  // Off by default: a folder need not be a git work tree, and choosing a branch
  // for one that is not fails the whole batch. The operator opts in.
  const [branch, setBranch] = useState(false)
  const seq = useRef(0)
  // Radix has no trigger to restore focus to on a controlled dialog, so the
  // opener is remembered and focused on close: a keyboard user lands back on
  // "Fix all" instead of <body>.
  const opener = useRef<HTMLElement | null>(null)
  useEffect(() => {
    if (open) opener.current = document.activeElement as HTMLElement | null
  }, [open])

  useEffect(() => {
    if (!open) {
      seq.current++
      return
    }
    const mine = ++seq.current
    setLoading(true)
    setFixes([])
    setError(null)
    setResult(null)
    api
      .vantageFixPreview(appId, runId)
      .then((r) => {
        if (seq.current === mine) setFixes(r.fixes)
      })
      .catch((e) => {
        if (seq.current === mine) setError(messageOf(e))
      })
      .finally(() => {
        if (seq.current === mine) setLoading(false)
      })
  }, [open, appId, runId])

  async function apply() {
    if (applying || fixes.length === 0) return
    setApplying(true)
    setError(null)
    try {
      const res = await api.vantageFixApply(appId, runId, { branch })
      setResult(res)
    } catch (e) {
      setError(messageOf(e))
    } finally {
      setApplying(false)
    }
  }

  function changeOpen(next: boolean) {
    if (!next && applying) return
    onOpenChange(next)
  }

  return (
    <Dialog open={open} onOpenChange={changeOpen}>
      <DialogContent
        aria-describedby="vantage-fix-desc"
        onCloseAutoFocus={(event) => {
          event.preventDefault()
          opener.current?.focus?.()
        }}
        className="w-[min(820px,calc(100vw-2rem))] max-h-[85vh] overflow-y-auto scroll-thin"
      >
        <DialogTitle>
          {result
            ? 'Fixes applied'
            : loading
              ? 'Building the patches'
              : `Review ${fixes.length || count} fix${(fixes.length || count) === 1 ? '' : 'es'}`}
        </DialogTitle>
        <DialogDescription id="vantage-fix-desc">
          {result
            ? result.branch
              ? 'The batch is committed on the branch below. Your own branch is untouched.'
              : 'The batch is on disk. Re-run the simulation to confirm it closed.'
            : 'Nothing is written until you apply. Each patch was rebuilt against the files as they are now.'}
        </DialogDescription>

        {error && (
          <div role="alert" className="mt-4 rounded-md border border-ember/40 px-4 py-3 text-sm text-ember">
            <p className="break-words">{error}</p>
            <p className="mt-1 text-xs text-ash">Nothing on disk was changed.</p>
          </div>
        )}

        {result && (
          <div className="mt-4 rounded-md border border-verdigris/40 px-4 py-3 text-sm">
            <p className="text-verdigris">
              {result.applied
                ? `${result.fixes.length} fix${result.fixes.length === 1 ? '' : 'es'} applied to ${result.files.length} file${result.files.length === 1 ? '' : 's'}.`
                : 'Nothing needed to change: the files already match every patch.'}
            </p>
            <ul className="mt-2 space-y-0.5 font-mono text-[11px] text-ash">
              {result.files.map((f) => (
                <li key={f}>{f}</li>
              ))}
            </ul>
            {result.branch && (
              <p className="mt-2 font-mono text-xs text-ivory/85">
                git diff {result.from}..{result.branch}
              </p>
            )}
            <div className="mt-3 flex justify-end">
              <Button variant="secondary" onClick={() => changeOpen(false)}>
                Done
              </Button>
            </div>
          </div>
        )}

        {!result && loading && <p className="mt-4 text-sm text-ash">Reading findings and files…</p>}

        {!result &&
          fixes.map((fx) => (
            <div key={fx.id} className="mt-4 rounded-md border border-seam p-4">
              <p className="text-sm text-ivory">{fx.title}</p>
              <p className="mt-0.5 text-xs text-ash">{fx.summary}</p>
              <Diff diff={fx.diff} files={fx.files} />
            </div>
          ))}

        {!result && fixes.length > 0 && (
          <div className="mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-seam pt-4">
            <label className="flex items-center gap-2 text-xs text-ash">
              <input
                type="checkbox"
                className="accent-gold"
                checked={branch}
                disabled={!canBranch || applying}
                onChange={(e) => setBranch(e.target.checked)}
              />
              Commit on a branch of its own (needs a git work tree)
            </label>
            <div className="flex items-center gap-2">
              <Button variant="ghost" onClick={() => changeOpen(false)} disabled={applying}>
                Cancel
              </Button>
              <Button variant="primary" onClick={() => void apply()} disabled={applying}>
                {applying ? 'Applying…' : `Apply ${fixes.length} fix${fixes.length === 1 ? '' : 'es'}`}
              </Button>
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}
