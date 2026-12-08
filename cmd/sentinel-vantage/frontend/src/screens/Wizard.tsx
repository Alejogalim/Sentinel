import { useEffect, useRef, useState } from 'react'
import { AddAppDialog } from '../components/AddAppDialog'
import { WizardProgress, type WizardStep } from '../components/WizardProgress'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '../components/ui/card'
import { api, type CoreApp, type Finding, type ScanReport } from '../lib/api'
import type { AppView } from '../lib/useApps'
import type { CoreStatus } from '../lib/useCore'
import { exposureBand, exposureOf } from '../lib/score'
import { cn } from '../lib/utils'

const DONE_KEY = 'sentinel.wizard.v1'

/** True once the person finished or skipped setup on this machine. */
export function wizardCompleted(): boolean {
  try {
    return localStorage.getItem(DONE_KEY) === 'done'
  } catch {
    return false
  }
}

/** The wizard is a first-run aid, not a lock: finishing or leaving turns it off. */
export function markWizardCompleted() {
  try {
    localStorage.setItem(DONE_KEY, 'done')
  } catch {
    // A browser with storage disabled just sees the wizard again next launch.
  }
}

export function resetWizard() {
  try {
    localStorage.removeItem(DONE_KEY)
  } catch {
    // Nothing stored, nothing to remove.
  }
}

type ScanState =
  | { state: 'idle' }
  | { state: 'running' }
  | { state: 'done'; report: ScanReport }
  | { state: 'failed'; message: string }

type ProtectionKey = 'dragnet' | 'perimeter' | 'tripwire'

const protections: {
  key: ProtectionKey
  name: string
  copy: string
  built: boolean
  note: string
}[] = [
  {
    key: 'dragnet',
    name: 'Dragnet scan',
    copy: 'Finds secrets, client-side logic and source maps in your app.',
    built: true,
    note: 'Working now — this is the scan you just ran.',
  },
  {
    key: 'perimeter',
    name: 'Perimeter',
    copy: 'Watches requests to your app and blocks sessions that behave like a scraper.',
    built: true,
    note: 'Working now — run Tradequote behind Perimeter and watch the Monitor.',
  },
  {
    key: 'tripwire',
    name: 'Tripwire',
    copy: 'Plants canaries that tell you when someone copies the app.',
    built: true,
    note: 'Not built into this build yet.',
  },
]

const categoryLabel: Record<Finding['category'], string> = {
  secret: 'Secret in the bundle',
  logic_in_client: 'Business logic in the client',
  sourcemap: 'Source map shipped',
  endpoint_map: 'Endpoint map',
  prompt_leak: 'Prompt leaked',
  debug_artifact: 'Debug leftover',
}

const severityTone: Record<Finding['severity'], string> = {
  critical: 'text-ember border-ember/40',
  high: 'text-ember border-ember/30',
  medium: 'text-gold border-gold/30',
  low: 'text-ash border-seam',
}

/** The scan headline on step 2: exposure, its band word, and the scale. */
function ExposureReadout({ report }: { report: ScanReport }) {
  const exposure = exposureOf(report)
  const band = exposureBand(report)
  return (
    <div>
      <p className="text-[10px] uppercase tracking-widest text-ash">Exposure</p>
      <div className={cn('mt-1 font-display text-6xl leading-none', band.tone)} aria-hidden>
        {exposure ?? '—'}
      </div>
      <p className="mt-1 text-xs text-ash">out of 100 · {band.label} · lower is better</p>
    </div>
  )
}

/**
 * First-run setup for Simple mode: add app → scan → pick protections.
 * Every step can be left: "Skip setup" and "Switch to Advanced" are always on
 * screen, so nobody who knows what they are doing is trapped in a tutorial.
 */
export function Wizard({
  apps,
  status,
  onAdd,
  onFinish,
  onSwitchToAdvanced,
  onOpenReport,
}: {
  apps: AppView[]
  status: CoreStatus
  onAdd: (input: {
    name: string
    kind: 'url' | 'folder' | 'both'
    target: string
    root?: string
  }) => Promise<CoreApp>
  onFinish: () => void
  onSwitchToAdvanced: () => void
  onOpenReport: () => void
}) {
  const [step, setStep] = useState<WizardStep>(1)
  /** Kept locally so a slow app-list refresh cannot derail the scan or the name. */
  const [chosenApp, setChosenApp] = useState<{ id: number; name: string } | null>(null)
  const [addOpen, setAddOpen] = useState(false)
  /** The app AddAppDialog just created, waiting for the dialog to close. */
  const [pendingApp, setPendingApp] = useState<CoreApp | null>(null)
  const [scan, setScan] = useState<ScanState>({ state: 'idle' })
  const [announcement, setAnnouncement] = useState('')
  const [chosen, setChosen] = useState<Record<ProtectionKey, boolean>>({
    dragnet: true,
    perimeter: true,
    tripwire: true,
  })

  const headingRef = useRef<HTMLHeadingElement>(null)
  /** The step whose heading last took focus; also skips focus on first paint. */
  const lastStep = useRef<WizardStep | null>(null)
  /** Guards against an in-flight scan landing on a different app. */
  const scanToken = useRef<number | null>(null)
  /** One automatic scan per app; a failed one is retried with its button. */
  const scannedFor = useRef<number | null>(null)

  useEffect(() => {
    if (lastStep.current === step) return
    const first = lastStep.current === null
    lastStep.current = step
    if (first) return
    // Next frame, so a closing AddAppDialog has finished handing focus back.
    const id = requestAnimationFrame(() => headingRef.current?.focus())
    return () => cancelAnimationFrame(id)
  }, [step])

  async function runScan() {
    if (!chosenApp) return
    const id = chosenApp.id
    const name = chosenApp.name
    scanToken.current = id
    setScan({ state: 'running' })
    setAnnouncement(`Scanning ${name}.`)
    try {
      const report = await api.scan(id)
      if (scanToken.current !== id) return
      setScan({ state: 'done', report })
      const exposure = exposureOf(report)
      setAnnouncement(
        `Scan finished. ${report.findings.length} ${
          report.findings.length === 1 ? 'finding' : 'findings'
        }. ${exposure === null ? 'Exposure not measured.' : `Exposure ${exposure} out of 100 — lower is better.`}`,
      )
    } catch (e) {
      if (scanToken.current !== id) return
      const message = (e as Error).message
      setScan({ state: 'failed', message })
      setAnnouncement(`The scan did not finish. ${message}`)
    }
  }

  // Step 2 scans once on arrival. The button below is "Scan again".
  useEffect(() => {
    if (step !== 2 || status !== 'online' || !chosenApp) return
    if (scannedFor.current === chosenApp.id) return
    scannedFor.current = chosenApp.id
    void runScan()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [step, status, chosenApp])

  // AddAppDialog closes itself after onAdd resolves; advance after that so
  // Radix can hand focus back before this step takes it.
  useEffect(() => {
    if (addOpen || !pendingApp) return
    const created = pendingApp
    setPendingApp(null)
    chooseApp(created.id, created.name)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [addOpen, pendingApp])

  function chooseApp(id: number, name?: string) {
    const nextName = name ?? apps.find((a) => a.id === id)?.name ?? 'this app'
    scanToken.current = null
    scannedFor.current = null
    setScan({ state: 'idle' })
    setChosenApp({ id, name: nextName })
    setStep(2)
    setAnnouncement(`Next: scan ${nextName}.`)
  }

  async function addFromDialog(input: {
    name: string
    kind: 'url' | 'folder' | 'both'
    target: string
    root?: string
  }) {
    const created = await onAdd(input)
    setPendingApp(created)
    return created
  }

  function finish() {
    onFinish()
  }

  const appName = chosenApp?.name ?? 'this app'

  return (
    <div>
      <div className="mb-6 flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-[10px] font-semibold uppercase tracking-widest text-gold">Setup</p>
          <p className="mt-1 text-sm text-ash">Three steps, about two minutes.</p>
        </div>
        <div className="flex flex-wrap gap-1">
          <Button variant="ghost" size="sm" onClick={onSwitchToAdvanced}>
            Switch to Advanced
          </Button>
          <Button variant="ghost" size="sm" onClick={finish}>
            Skip setup
          </Button>
        </div>
      </div>

      <WizardProgress current={step} />

      <p role="status" aria-live="polite" className="sr-only">
        {announcement}
      </p>

      {step === 1 && (
        <section>
          <p className="text-[11px] uppercase tracking-widest text-ash">Step 1 of 3</p>
          <h1
            ref={headingRef}
            tabIndex={-1}
            className="mt-1 text-xl font-semibold focus-visible:outline-2"
          >
            Add the app you want to protect
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-ash">
            A live URL is the quickest start. A source folder gets the fuller scan.
          </p>

          {apps.length > 0 && (
            <Card className="mt-5">
              <CardHeader>
                <CardTitle>Use an app you already added</CardTitle>
              </CardHeader>
              <CardBody>
                <ul className="space-y-2">
                  {apps.map((a) => (
                    <li
                      key={a.id}
                      className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-seam px-3 py-2"
                    >
                      <div className="min-w-0">
                        <div className="text-sm text-ivory">{a.name}</div>
                        <div className="truncate font-mono text-[11px] text-ash" title={a.target}>
                          {a.target}
                        </div>
                      </div>
                      <Button size="sm" onClick={() => chooseApp(a.id)}>
                        Use {a.name}
                        <span className="sr-only"> for setup</span>
                      </Button>
                    </li>
                  ))}
                </ul>
                <p className="mt-3 text-xs text-ash">Or add another one.</p>
              </CardBody>
            </Card>
          )}

          <div className="mt-5">
            <Button
              variant="primary"
              onClick={() => setAddOpen(true)}
              disabled={status !== 'online'}
            >
              Add a new app
            </Button>
            {status === 'connecting' ? (
              <p className="mt-2 max-w-xl text-sm text-ash">Looking for the Vantage core…</p>
            ) : status === 'offline' ? (
              <p className="mt-2 max-w-xl text-sm text-ash">
                The Vantage core is not running, so there is nothing to add the app to. Start it with{' '}
                <code className="font-mono text-ivory">make dev</code> and this button turns on.
              </p>
            ) : (
              <p className="mt-2 max-w-xl text-xs text-ash">
                Nothing is uploaded. Sentinel reads the page or folder on this machine.
              </p>
            )}
          </div>
        </section>
      )}

      {step === 2 && (
        <section>
          <p className="text-[11px] uppercase tracking-widest text-ash">Step 2 of 3</p>
          <h1
            ref={headingRef}
            tabIndex={-1}
            className="mt-1 text-xl font-semibold focus-visible:outline-2"
          >
            Scan {appName}
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-ash">
            Dragnet looks for secrets, client-side logic and source maps. It reads the app on this
            machine.
          </p>

          {status === 'connecting' && (
            <p className="mt-5 text-sm text-ash">Looking for the Vantage core…</p>
          )}

          {status === 'offline' && (
            <div className="mt-5 rounded-md border border-seam bg-basalt px-4 py-3 text-sm text-ash">
              <span className="font-medium text-ivory">The Vantage core is not running.</span> Start
              it with <code className="font-mono text-ivory">make dev</code>, then come back — this
              step scans when the core is up.
            </div>
          )}

          {scan.state === 'running' && (
            <Card className="mt-5" aria-busy>
              <CardBody className="flex items-center gap-3 text-ivory">
                <span aria-hidden className="size-1.5 rounded-full bg-gold" />
                Scanning… this usually takes a few seconds.
              </CardBody>
            </Card>
          )}

          {scan.state === 'failed' && (
            <div className="mt-5 rounded-md border border-ember/40 bg-basalt px-4 py-3">
              <p className="text-sm text-ember">
                The scan did not finish. The core said: {scan.message}
              </p>
              <p className="mt-1 text-xs text-ash">
                Check that the app is reachable, then try again.
              </p>
              <Button size="sm" className="mt-3" onClick={() => void runScan()}>
                Try again
              </Button>
            </div>
          )}

          {scan.state === 'done' && (
            <div className="mt-5 space-y-3">
              <Card>
                <div className="flex flex-wrap items-end justify-between gap-4">
                  <ExposureReadout report={scan.report} />
                  <div className="text-right text-xs text-ash">
                    <p className="text-sm text-ivory">
                      {scan.report.findings.length}{' '}
                      {scan.report.findings.length === 1 ? 'finding' : 'findings'}
                    </p>
                    <p className="mt-1">{scan.report.files} files read</p>
                  </div>
                </div>
                {scan.report.findings.length > 0 && (
                  <Button variant="secondary" size="sm" className="mt-4" onClick={onOpenReport}>
                    See the full report in Dragnet
                  </Button>
                )}
                <p className="mt-4 text-sm text-ash">
                  {scan.report.findings.length === 0
                    ? 'Nothing found: no secrets, no logic in the client, no source maps. That is an honest good result — Dragnet only reports what it can see.'
                    : 'Each finding is a way someone can copy or learn from your app. The Dragnet screen has the location and a fix for every one.'}
                </p>
              </Card>

              {scan.report.findings.length > 0 && (
                <Card>
                  <CardHeader>
                    <CardTitle>What turned up</CardTitle>
                    <Badge tone="ash">{scan.report.findings.length} total</Badge>
                  </CardHeader>
                  <CardBody>
                    <ul className="space-y-2">
                      {scan.report.findings.slice(0, 3).map((f) => (
                        <li
                          key={f.id}
                          className="flex flex-wrap items-center gap-2 rounded-md border border-seam px-3 py-2"
                        >
                          <span
                            className={cn(
                              'rounded-full border px-2 py-0.5 text-[10px] uppercase tracking-wide',
                              severityTone[f.severity],
                            )}
                          >
                            {f.severity}
                          </span>
                          <span className="text-sm text-ivory">{categoryLabel[f.category]}</span>
                        </li>
                      ))}
                    </ul>
                    {scan.report.findings.length > 3 && (
                      <p className="mt-3 text-xs text-ash">
                        {scan.report.findings.length - 3} more. Open Dragnet from the sidebar for
                        the full list and the fixes.
                      </p>
                    )}
                  </CardBody>
                </Card>
              )}
            </div>
          )}

          <div className="mt-6 flex flex-wrap items-center gap-2">
            {scan.state === 'done' && (
              <Button variant="primary" onClick={() => setStep(3)}>
                Protect this app
              </Button>
            )}
            <Button
              variant="ghost"
              onClick={() => {
                scanToken.current = null
                setStep(1)
              }}
            >
              Back
            </Button>
            {scan.state === 'done' && (
              <Button variant="ghost" onClick={() => void runScan()}>
                Scan again
              </Button>
            )}
            {scan.state === 'running' && (
              <span className="text-xs text-ash">Waiting for the scan to finish…</span>
            )}
          </div>
        </section>
      )}

      {step === 3 && (
        <section>
          <p className="text-[11px] uppercase tracking-widest text-ash">Step 3 of 3</p>
          <h1
            ref={headingRef}
            tabIndex={-1}
            className="mt-1 text-xl font-semibold focus-visible:outline-2"
          >
            Protect {appName}
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-ash">
            These are the protections Sentinel recommends. They are pre-selected so you can keep them
            all, or turn off the ones you do not want in your plan.
          </p>

          <ul className="mt-5 space-y-3">
            {protections.map((p) => {
              const id = `protect-${p.key}`
              const noteId = `${id}-note`
              return (
                <li
                  key={p.key}
                  className="flex flex-wrap items-start justify-between gap-4 rounded-lg border border-seam bg-basalt/80 p-4"
                >
                  <div className="min-w-0 max-w-xl">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-ivory">{p.name}</span>
                      <Badge tone={p.built ? 'verdigris' : 'ash'}>
                        {p.built ? 'working now' : 'not built yet'}
                      </Badge>
                    </div>
                    <p className="mt-1 text-sm text-ash">{p.copy}</p>
                    <p id={noteId} className="mt-1 text-xs text-ash">
                      {p.note}
                    </p>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    id={id}
                    aria-label={`${p.name} protection`}
                    aria-checked={chosen[p.key]}
                    aria-describedby={noteId}
                    onClick={() => setChosen((c) => ({ ...c, [p.key]: !c[p.key] }))}
                    className={cn(
                      'inline-flex h-8 shrink-0 items-center gap-2 rounded-md border px-3 text-xs transition-colors',
                      chosen[p.key]
                        ? 'border-gold/60 bg-raised text-ivory'
                        : 'border-seam text-ash hover:text-ivory',
                    )}
                  >
                    <span
                      aria-hidden
                      className={cn(
                        'size-1.5 rounded-full',
                        chosen[p.key] ? 'bg-gold' : 'bg-ash/40',
                      )}
                    />
                    {chosen[p.key] ? 'On' : 'Off'}
                  </button>
                </li>
              )
            })}
          </ul>

          <p className="mt-4 max-w-2xl text-xs text-ash">
            These switches are a plan for this app. This build does not save them or switch anything
            on yet. Dragnet, Perimeter, Tripwire, Witness and Vouch are working in this build; the switches above are a plan, not a setting.
          </p>

          <div className="mt-6 flex flex-wrap items-center gap-2">
            <Button variant="primary" onClick={finish}>
              Finish
            </Button>
            <Button variant="ghost" onClick={finish}>
              Skip this step
            </Button>
            <Button variant="ghost" onClick={() => setStep(2)}>
              Back
            </Button>
          </div>
        </section>
      )}

      <AddAppDialog open={addOpen} onOpenChange={setAddOpen} onAdd={addFromDialog} />
    </div>
  )
}
