import { useEffect, useState } from 'react'
import { api, type ApplyResult, type Consent, type Finding, type ScanReport } from '../lib/api'
import type { AppView } from '../lib/useApps'
import { ConsentDialog } from '../components/ConsentDialog'
import { FixDialog } from '../components/FixDialog'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '../components/ui/card'
import { cn } from '../lib/utils'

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
  high: 'text-ember/90 border-ember/30',
  medium: 'text-gold border-gold/30',
  low: 'text-ash border-seam',
}

function scoreTone(score: number) {
  if (score >= 80) return 'text-verdigris'
  if (score >= 50) return 'text-gold'
  return 'text-ember'
}

function shortLocation(f: Finding) {
  const l = f.location
  const where = l.url || l.file || ''
  return l.line ? `${where}:${l.line}` : where
}

export function Dragnet({ apps, status }: { apps: AppView[]; status: string }) {
  const [selected, setSelected] = useState<number | null>(apps[0]?.id ?? null)
  const [report, setReport] = useState<ScanReport | null>(null)
  const [scanning, setScanning] = useState(false)
  const [error, setError] = useState<string | null>(null)
  /** AI triage is opt-in per session; rules-only stays the default path. */
  const [triage, setTriage] = useState(false)
  /** The cloud preview awaiting approval before any chunk leaves the machine. */
  const [consent, setConsent] = useState<Consent | null>(null)
  const [consentOpen, setConsentOpen] = useState(false)
  /** The finding whose patch is open in the dialog. */
  const [fixFor, setFixFor] = useState<Finding | null>(null)
  /** findingId -> where the patch went, so a card can say what already happened. */
  const [applied, setApplied] = useState<Record<string, string>>({})

  useEffect(() => {
    if (selected === null && apps.length > 0) setSelected(apps[0].id)
  }, [apps, selected])

  // A report, its applied fixes and a pending preview belong to one app;
  // switching app starts clean rather than approving another app's code.
  useEffect(() => {
    setApplied({})
    setFixFor(null)
    setConsent(null)
    setConsentOpen(false)
  }, [selected])

  // A previous report for this app survives a screen switch.
  useEffect(() => {
    if (selected === null || status !== 'online') return
    let alive = true
    api
      .report(selected)
      .then((r) => alive && setReport(r))
      .catch(() => alive && setReport(null))
    return () => {
      alive = false
    }
  }, [selected, status])

  async function runScan(opts?: { ai?: boolean; consent?: boolean }) {
    if (selected === null) return
    setScanning(true)
    setError(null)
    try {
      setReport(await api.scan(selected, opts))
      // A fresh report is the truth: a patched finding is only "fixed" if it is
      // gone now, so drop the old notes.
      setApplied({})
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setScanning(false)
    }
  }

  // With triage off the scan is the rules-only path it always was. With it on a
  // local model needs no preview; a cloud one does, and the scan waits for the
  // user to approve the exact redacted chunks.
  async function scan() {
    if (selected === null) return
    if (!triage) {
      await runScan()
      return
    }
    setScanning(true)
    setError(null)
    try {
      const preview = await api.consent(selected)
      if (preview.local) {
        await runScan({ ai: true })
        return
      }
      setConsent(preview)
      setConsentOpen(true)
    } catch (e) {
      // 409 is the core saying there is no provider to preview for: the scan
      // would be rules-only, so say that instead of opening a hollow dialog.
      const err = e as { status?: number; message?: string }
      setError(
        err.status === 409
          ? `${err.message ?? 'No AI provider configured'} — set SENTINEL_AI_PROVIDER=ollama or SENTINEL_AI_KEY, or scan without AI triage.`
          : err.message || 'The scan did not run.',
      )
      setConsent(null)
      setConsentOpen(false)
    } finally {
      setScanning(false)
    }
  }

  async function acceptConsent() {
    setConsentOpen(false)
    await runScan({ ai: true, consent: true })
  }

  function noteApplied(result: ApplyResult, finding: Finding) {
    const where = result.path || 'the file'
    setApplied((m) => ({
      ...m,
      [finding.id]: result.branch ? `${where} on ${result.branch}` : where,
    }))
  }

  const app = apps.find((a) => a.id === selected)

  return (
    <>
      <div className="mb-6 flex items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold">Dragnet</h1>
          <p className="mt-1 text-sm text-ash">
            What your app hands to anyone who opens it: secrets, logic, source maps, prompts.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            type="button"
            role="switch"
            aria-checked={triage}
            onClick={() => setTriage((v) => !v)}
            disabled={status !== 'online'}
            className={cn(
              'flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-xs disabled:opacity-50',
              triage ? 'border-gold/50 text-gold' : 'border-seam text-ash hover:text-ivory',
            )}
          >
            <span
              aria-hidden
              className={cn(
                'size-2 rounded-full',
                triage ? 'bg-gold' : 'bg-ash/40',
              )}
            />
            AI triage
          </button>
          <Button
            variant="primary"
            onClick={scan}
            disabled={status !== 'online' || selected === null || scanning}
          >
            {scanning ? 'Scanning…' : 'Scan now'}
          </Button>
        </div>
      </div>

      {apps.length === 0 && (
        <Card className="py-10 text-center">
          <CardTitle className="text-base">Nothing to scan yet</CardTitle>
          <CardBody className="mx-auto mt-2 max-w-md">
            Add an app on the Apps screen first — a live URL for a quick exposure check, or a source
            folder for the full pass.
          </CardBody>
        </Card>
      )}

      {apps.length > 0 && (
        <div className="mb-5 flex flex-wrap gap-2">
          {apps.map((a) => (
            <button
              key={a.id}
              onClick={() => setSelected(a.id)}
              className={cn(
                'rounded-md border px-3 py-1.5 text-xs',
                a.id === selected
                  ? 'border-gold/50 bg-raised text-ivory'
                  : 'border-seam text-ash hover:text-ivory',
              )}
            >
              {a.name}
              <span className="ml-2 text-ash/60">{a.isURL ? 'URL' : 'folder'}</span>
            </button>
          ))}
        </div>
      )}

      {error && (
        <div className="mb-5 rounded-md border border-ember/40 bg-basalt px-4 py-3 text-sm text-ember">
          {error}
        </div>
      )}

      {report && (
        <div className="grid gap-5 lg:grid-cols-[240px_1fr]">
          <Card className="h-fit text-center">
            <div className="text-[10px] uppercase tracking-widest text-ash">Copyability</div>
            <div className={cn('font-display text-6xl leading-none mt-2', scoreTone(report.score))}>
              {report.score}
            </div>
            <div className="mt-1 text-xs text-ash">out of 100 · lower is worse</div>
            <div className="mt-4 space-y-1 text-left text-[11px] text-ash">
              <div className="flex justify-between">
                <span>Findings</span>
                <span className="text-ivory">{report.findings.length}</span>
              </div>
              <div className="flex justify-between">
                <span>Files</span>
                <span className="text-ivory">{report.files}</span>
              </div>
              <div className="flex justify-between">
                <span>Took</span>
                <span className="text-ivory">{Math.round(report.duration / 1e6)} ms</span>
              </div>
              <div className="flex justify-between">
                <span>Target</span>
                <span className="font-mono text-[10px] text-ivory">{report.kind}</span>
              </div>
            </div>
            {report.notes && report.notes.length > 0 && (
              <div className="mt-4 border-t border-seam pt-3 text-left text-[10px] text-ash/70">
                {report.notes.map((n) => (
                  <div key={n} className="mb-1">
                    {n}
                  </div>
                ))}
              </div>
            )}
          </Card>

          <div className="space-y-3">
            {report.findings.length === 0 ? (
              <Card>
                <CardTitle>Nothing found</CardTitle>
                <CardBody className="mt-1">
                  No secrets, no client-side business logic, no source maps. That is a good result —
                  and an honest one: Dragnet only reports what it can see.
                </CardBody>
              </Card>
            ) : (
              report.findings.map((f) => (
                <Card key={f.id}>
                  <CardHeader>
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className={cn('rounded-full border px-2 py-0.5 text-[10px] uppercase tracking-wide', severityTone[f.severity])}>
                          {f.severity}
                        </span>
                        <CardTitle>{categoryLabel[f.category]}</CardTitle>
                      </div>
                      <p className="mt-1 truncate font-mono text-[11px] text-ash" title={shortLocation(f)}>
                        {shortLocation(f)}
                      </p>
                    </div>
                    <span className="text-[10px] text-ash/60">{f.id}</span>
                  </CardHeader>
                  <CardBody>
                    <p className="rounded bg-void/60 px-3 py-2 font-mono text-[11px] text-ivory/90 overflow-hidden">
                      {f.evidence}
                    </p>
                    <p className="mt-3">{f.why}</p>
                    <p className="mt-2 text-ivory">
                      <span className="text-ash">Fix: </span>
                      {f.fix}
                    </p>
                    {f.autofix && (
                      <div className="mt-3 flex flex-wrap items-center gap-3">
                        <Badge tone="gold">autofix available</Badge>
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          className="border-gold/40 text-gold hover:bg-raised hover:text-gold-bright"
                          onClick={() => setFixFor(f)}
                        >
                          Fix…
                          <span className="sr-only"> — {categoryLabel[f.category]}</span>
                        </Button>
                        {applied[f.id] && (
                          <span className="text-[11px] text-verdigris">
                            patched <span className="font-mono">{applied[f.id]}</span> · scan again
                            to verify
                          </span>
                        )}
                      </div>
                    )}
                  </CardBody>
                </Card>
              ))
            )}
          </div>
        </div>
      )}

      {!report && apps.length > 0 && (
        <p className="text-sm text-ash">
          Pick an app and run a scan. URL scans read only the page and its scripts; folder scans read
          your source and respect <code className="font-mono text-ivory">.gitignore</code>.
          {triage &&
            ' AI triage is on: a local model runs in place, a cloud one asks you to approve the redacted chunks first.'}
        </p>
      )}

      {app && !report && scanning && <p className="mt-4 text-sm text-ash">Scanning {app.name}…</p>}

      {selected !== null && (
        <FixDialog
          // Remount per finding so a previous patch never flashes in the new one.
          key={fixFor?.id ?? 'none'}
          open={fixFor !== null}
          onOpenChange={(open) => {
            if (!open) setFixFor(null)
          }}
          appId={selected}
          finding={fixFor}
          // A URL app has no files to patch, so it never offers the branch path.
          canBranch={app ? !app.isURL : false}
          onApplied={noteApplied}
          onScanAgain={() => {
            setFixFor(null)
            void scan()
          }}
        />
      )}

      <ConsentDialog
        open={consentOpen}
        onOpenChange={setConsentOpen}
        consent={consent}
        appName={app?.name ?? 'this app'}
        onAccept={() => void acceptConsent()}
        busy={scanning}
      />
    </>
  )
}
