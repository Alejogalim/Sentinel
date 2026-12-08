import { Fragment, useCallback, useEffect, useState } from 'react'
import { ChevronDown } from 'lucide-react'
import { api, CoreError, type CarbonResults, type CarbonRow } from '../../lib/api'
import type { CoreStatus } from '../../lib/useCore'
import { providerLabel, useAIStatus } from '../../lib/useAIStatus'
import { Badge } from '../ui/badge'
import { Button } from '../ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '../ui/card'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from '../ui/dialog'
import { cn } from '../../lib/utils'

type LabProblem = { message: string; hint: string; unavailable: boolean }

/**
 * The lab answers {"error": "..."}, which lib/api turns into a CoreError. A
 * core built before the Carbon routes is a normal state while the Go side
 * lands, so 404 becomes a sentence instead of an error page.
 */
function readLabProblem(e: unknown): LabProblem {
  if (e instanceof CoreError) {
    const said = e.message.trim()
    if (e.status === 404 || e.status === 501) {
      return {
        message: 'This core build has no Carbon routes yet.',
        hint: 'Measurements start working once the Go side ships its routes.',
        unavailable: true,
      }
    }
    if (/no consent for a cloud/i.test(said)) {
      return {
        message: 'The cloud model needs consent first.',
        hint: 'Approve sending the built bundle in the dialog. If you already did, turn on cloud previews in Settings, or switch to a local model.',
        unavailable: false,
      }
    }
    if (/already running/i.test(said)) {
      return {
        message: 'A measurement is already running.',
        hint: 'Only one batch runs at a time so the builds cannot interleave. The table updates when it finishes.',
        unavailable: false,
      }
    }
    if (/no ai provider/i.test(said)) {
      return {
        message: 'No AI provider is configured.',
        hint: 'The JS measurement needs a model to try the reconstruction. Set one up in Settings.',
        unavailable: false,
      }
    }
    return {
      message: said || `The core answered ${e.status}.`,
      hint: 'Nothing was changed. Try again; if it keeps failing, the core log on :7710 has the reason.',
      unavailable: false,
    }
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return {
    message: said || 'The core did not answer.',
    hint: 'Carbon reads the stored run logs through the core on :7710. Start it with make dev and try again.',
    unavailable: false,
  }
}

/** A value in its own unit; counts lose the decimal, rates keep one. */
function value(v: number, unit: string) {
  switch (unit) {
    case '%':
      return `${v.toFixed(1)}%`
    case 'MB':
      return `${v.toFixed(1)} MB`
    case 's':
      return `${v.toFixed(1)}s`
    case 'of 50':
      return `${v.toFixed(1)}/50`
    default:
      return Math.round(v).toLocaleString()
  }
}

/**
 * A token count cut off by the budget is a lower bound, not a measurement.
 * Only the tokens-out row can be capped; every other number is exact.
 */
function boundedValue(row: CarbonRow, v: number, capped: number) {
  const text = value(v, row.unit)
  return row.metric === 'Tokens out' && capped > 0 ? `≥${text}` : text
}

/** "3 of 5 hardened runs hit the cap" for the tokens-out row. */
function capNote(row: CarbonRow): string {
  const parts: string[] = []
  if (row.plainCapped && row.plainCapped > 0) {
    parts.push(`${row.plainCapped} of ${row.plainN} plain`)
  }
  if (row.hardenedCapped && row.hardenedCapped > 0) {
    parts.push(`${row.hardenedCapped} of ${row.hardenedN} hardened`)
  }
  return parts.length > 0 ? `${parts.join(' and ')} hit the cap` : ''
}

/** The per-run spread, shown only when more than one run backs the mean. */
function spread(min: number, max: number, unit: string, n: number) {
  if (n < 2) return ''
  const tail = unit === 'MB' ? ' MB' : unit === 's' ? 's' : ''
  const bare = (v: number) =>
    unit === '%'
      ? `${v.toFixed(1)}%`
      : unit === 'MB' || unit === 's' || unit === 'of 50'
        ? v.toFixed(1)
        : Math.round(v).toLocaleString()
  return `${bare(min)}–${bare(max)}${tail}`
}

/**
 * Change from plain to hardened, and whether it moves the defenders' way.
 * `better` is the row's own direction: fewer recovered names is better, more
 * tokens spent on the reconstruction is better.
 */
function change(row: CarbonRow): { text: string; improved: boolean; flat: boolean } | null {
  if (row.plain === 0) {
    return row.hardened === 0 ? null : { text: 'new', improved: false, flat: false }
  }
  const pct = ((row.hardened - row.plain) / row.plain) * 100
  const improved = row.better === 'lower' ? row.hardened < row.plain : row.hardened > row.plain
  const sign = pct > 0 ? '+' : pct < 0 ? '−' : ''
  return { text: `${sign}${Math.abs(pct).toFixed(1)}%`, improved, flat: Math.abs(pct) < 0.05 }
}

function RowLine({ row }: { row: CarbonRow }) {
  const d = change(row)
  return (
    <tr className="align-top">
      <td className="border-b border-seam/60 px-2 py-2.5 text-ivory">
        {row.metric}
        <span className="ml-2 text-[11px] text-ash">
          {row.unit === '%' ? 'percent' : row.unit === 'of 50' ? '' : row.unit}
        </span>
        {row.metric === 'Tokens out' && row.maxTokens ? (
          <div className="mt-0.5 text-[10px] text-ash/70">
            budget {value(row.maxTokens, 'tokens')} tokens
            {capNote(row) && ` · ${capNote(row)}`}
          </div>
        ) : null}
      </td>
      <td className="border-b border-seam/60 px-2 py-2.5">
        <div className="font-mono text-sm text-ivory">
          {boundedValue(row, row.plain, row.plainCapped ?? 0)}
        </div>
        <div className="font-mono text-[10px] text-ash/70">
          {spread(row.plainMin, row.plainMax, row.unit, row.plainN)}
        </div>
      </td>
      <td className="border-b border-seam/60 px-2 py-2.5">
        <div className="font-mono text-sm text-ivory">
          {boundedValue(row, row.hardened, row.hardenedCapped ?? 0)}
        </div>
        <div className="font-mono text-[10px] text-ash/70">
          {spread(row.hardenedMin, row.hardenedMax, row.unit, row.hardenedN)}
        </div>
      </td>
      <td
        className={cn(
          'border-b border-seam/60 px-2 py-2.5 font-mono text-sm',
          d?.improved && !d.flat ? 'text-gold' : 'text-ash',
        )}
      >
        {d ? (
          <>
            {d.text}
            <span className="ml-1.5 text-[10px] tracking-wide">
              {d.flat ? 'unchanged' : d.improved ? 'better' : 'worse'}
            </span>
          </>
        ) : (
          '—'
        )}
      </td>
      <td
        className="border-b border-seam/60 px-2 py-2.5 font-mono text-sm text-ivory"
        title={`${row.plainN} plain + ${row.hardenedN} hardened run(s)`}
      >
        {row.n}
        <div className="text-[10px] text-ash/70">
          {row.plainN}+{row.hardenedN}
        </div>
      </td>
    </tr>
  )
}

/** One card per kind, with a subheading per measured target. */
function KindTable({ kind, rows }: { kind: 'go' | 'js'; rows: CarbonRow[] }) {
  const targets = [...new Set(rows.map((r) => r.target))]
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{kind === 'go' ? 'Go binaries' : 'JavaScript bundle'}</CardTitle>
          <p className="mt-1 max-w-2xl text-xs text-ash">
            {kind === 'go'
              ? 'go build -trimpath against garble -literals -tiny. Symbols and source names are what go tool nm and a strings scan recover from the shipped binary.'
              : 'The plain esbuild bundle against javascript-obfuscator at its shipping preset. A model is asked to rebuild the pricing function, and its answer is run against 50 test vectors.'}
          </p>
        </div>
        <Badge tone="gold">{kind === 'go' ? 'Go' : 'JS'}</Badge>
      </CardHeader>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[42rem] text-left text-sm">
          <thead>
            <tr className="text-[10px] uppercase tracking-widest text-ash">
              <th scope="col" className="px-2 py-2 font-medium">
                Metric
              </th>
              <th scope="col" className="px-2 py-2 font-medium">
                Plain
              </th>
              <th scope="col" className="px-2 py-2 font-medium">
                Hardened
              </th>
              <th scope="col" className="px-2 py-2 font-medium">
                Change
              </th>
              <th scope="col" className="px-2 py-2 font-medium">
                n
              </th>
            </tr>
          </thead>
          <tbody>
            {targets.map((target) => {
              const groupRows = rows.filter((r) => r.target === target)
              const first = groupRows[0]
              const model = first?.model ? ` · ${first.model}` : ''
              const baseline =
                kind === 'go' && first?.baselineExcluded
                  ? ` · baseline-excluded: ${first.baselineExcluded.toLocaleString()}`
                  : ''
              const tools =
                first?.plainTool && first?.hardenedTool
                  ? `${first.plainTool} → ${first.hardenedTool}`
                  : undefined
              return (
                <Fragment key={target}>
                  <tr>
                    <td
                      colSpan={5}
                      title={tools}
                      className="border-b border-seam px-2 pb-1 pt-4 text-[11px] uppercase tracking-widest text-gold"
                    >
                      {target}
                      <span className="normal-case tracking-normal text-ash">{model}</span>
                      {baseline && (
                        <span className="normal-case tracking-normal text-ash/80">{baseline}</span>
                      )}
                    </td>
                  </tr>
                  {groupRows.map((row) => (
                    <RowLine key={`${target}-${row.metric}`} row={row} />
                  ))}
                </Fragment>
              )
            })}
          </tbody>
        </table>
      </div>
    </Card>
  )
}

/**
 * The cloud gate for the JS lab run. The run sends exactly the built bundles
 * the model reads, and the dialog says so.
 */
function LabConsentDialog({
  open,
  onOpenChange,
  provider,
  model,
  onAccept,
  busy,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  provider: string
  model: string
  onAccept: () => void
  busy: boolean
}) {
  return (
    <Dialog open={open} onOpenChange={(next) => !busy && onOpenChange(next)}>
      <DialogContent aria-describedby="carbon-lab-consent-desc" className="w-[min(560px,calc(100vw-2rem))]">
        <DialogTitle>Send the built bundle to the cloud model?</DialogTitle>
        <DialogDescription id="carbon-lab-consent-desc">
          The JS measurement asks the model to rebuild the pricing function from what a copier
          would have: the shipped bundle, plain and obfuscated, five times each.
        </DialogDescription>

        <ul className="mt-4 list-disc space-y-1 pl-5 text-sm text-ivory">
          <li>The minified plain bundle of the pricing module.</li>
          <li>The obfuscated bundle of the same module.</li>
          <li>Nothing else — no source, no other files, no app data.</li>
        </ul>
        <p className="mt-3 text-[11px] text-ash">
          Model <span className="font-mono text-ivory">{model || 'the configured cloud model'}</span>{' '}
          via {provider}. Approving sends these bundles; nothing else leaves this machine.
        </p>

        <div className="mt-5 flex flex-wrap justify-end gap-2">
          <DialogClose asChild>
            <Button type="button" variant="ghost" disabled={busy}>
              Not now
            </Button>
          </DialogClose>
          <Button type="button" variant="primary" onClick={onAccept} disabled={busy}>
            {busy ? 'Measuring…' : 'Send and measure'}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}

/**
 * The old Carbon tables, unchanged: they measure Sentinel's own Go binary and
 * JS bundle, never the selected app. Collapsed by default, under a caption that
 * says exactly that.
 */
export function LabBenchmark({ status }: { status: CoreStatus }) {
  const [results, setResults] = useState<CarbonResults | null>(null)
  const [loading, setLoading] = useState(false)
  const [running, setRunning] = useState<'go' | 'js' | null>(null)
  const [problem, setProblem] = useState<LabProblem | null>(null)
  const [consentOpen, setConsentOpen] = useState(false)
  const [announcement, setAnnouncement] = useState('')

  const ai = useAIStatus(status)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const next = await api.carbonResults()
      setResults(next)
      setProblem(null)
    } catch (e) {
      const p = readLabProblem(e)
      setProblem(p)
      if (p.unavailable) setResults(null)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (status !== 'online') return
    void load()
  }, [status, load])

  async function runKind(kind: 'go' | 'js', consent = false) {
    if (running) return
    setRunning(kind)
    setProblem(null)
    setAnnouncement(
      kind === 'go'
        ? 'Building the plain and hardened Go binaries and reading them back.'
        : 'Rebuilding the pricing function from both bundles; this can take a few minutes.',
    )
    try {
      const res = await api.carbonRun({ kind, consent })
      setResults(res)
      setAnnouncement(`Measurement finished: ${res.added ?? 0} new run log(s) stored.`)
    } catch (e) {
      const p = readLabProblem(e)
      setProblem(p)
      setAnnouncement(`Measurement failed: ${p.message}`)
    } finally {
      setRunning(null)
    }
  }

  /** A cloud model asks first; a local one never leaves this machine. */
  function startJS() {
    if (status !== 'online' || running) return
    if (ai.state === 'ready' && !ai.ai.local) {
      setConsentOpen(true)
      return
    }
    void runKind('js')
  }

  const busy = running !== null
  const disabled = status !== 'online' || busy
  const goRows = results?.rows.filter((r) => r.kind === 'go') ?? []
  const jsRows = results?.rows.filter((r) => r.kind === 'js') ?? []
  const rowCount = results?.rows.length ?? 0

  return (
    <details className="group mt-10 border border-seam bg-basalt">
      <summary className="flex cursor-pointer list-none items-start justify-between gap-4 px-5 py-4 [&::-webkit-details-marker]:hidden">
        <div>
          <h2 className="text-sm font-medium text-ivory">Lab benchmark</h2>
          <p className="mt-1 max-w-[70ch] text-[12px] leading-relaxed text-ash">
            Measures Sentinel’s own code — the Go binary and a JavaScript bundle — not your app.
            Kept for the measured claims behind Carbon.
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-3 pt-0.5">
          {rowCount > 0 && <span className="font-mono text-[11px] tabular-nums text-ash">{rowCount} rows</span>}
          <ChevronDown
            className="size-4 text-ash transition-transform group-open:rotate-180"
            strokeWidth={1.5}
            aria-hidden
          />
        </div>
      </summary>

      <div className="border-t border-seam px-5 py-5">
        <div className="mb-5 flex flex-wrap items-start justify-between gap-4">
          <div>
            <p className="text-sm text-ivory">Two builds, measured against each other</p>
            <p className="mt-1 text-xs text-ash">
              Read these rows as a price added to copying, not a lock. Each rerun adds its own logs,
              so the table grows with evidence instead of a claim.
            </p>
          </div>
          <div className="flex flex-col items-end gap-1.5">
            <div className="flex flex-wrap justify-end gap-2">
              <Button variant="secondary" onClick={startJS} disabled={disabled}>
                {running === 'js' ? 'Measuring JS…' : 'Measure JS bundle'}
              </Button>
              <Button variant="primary" onClick={() => void runKind('go')} disabled={disabled}>
                {running === 'go' ? 'Measuring Go…' : 'Run Go measurement'}
              </Button>
            </div>
            <p className="text-right text-[11px] text-ash">
              {running === 'go'
                ? 'Building two binaries and comparing what each exposes…'
                : running === 'js'
                  ? 'Model reconstructions in progress…'
                  : ai.state === 'ready'
                    ? `JS uses ${providerLabel(ai.ai.provider)} ${ai.ai.model}${ai.ai.local ? ' (local)' : ''}`
                    : ai.state === 'unavailable'
                      ? 'JS measurement: no usable model'
                      : 'checking the model…'}
            </p>
          </div>
        </div>

        <p role="status" className="sr-only">
          {announcement}
        </p>

        {status !== 'online' && (
          <div className="mb-5 rounded-md border border-seam bg-void px-4 py-3 text-sm text-ash">
            <span className="font-medium text-ivory">Vantage core is not running.</span> Carbon reads
            the stored run logs through the core on{' '}
            <code className="font-mono text-ivory">:7710</code>; start it with{' '}
            <code className="font-mono text-ivory">make dev</code>.
          </div>
        )}

        {problem && (
          <div
            role="alert"
            className={cn(
              'mb-5 rounded-md border bg-void px-4 py-3',
              problem.unavailable ? 'border-seam' : 'border-gold/40',
            )}
          >
            <p className={cn('text-sm', problem.unavailable ? 'text-ivory' : 'text-gold')}>
              {problem.message}
            </p>
            <p className="mt-1 text-xs text-ash">{problem.hint}</p>
          </div>
        )}

        {loading && !results && <p className="mb-4 text-sm text-ash">Reading the stored run logs…</p>}

        {results && results.rows.length === 0 && (
          <Card className="py-10 text-center">
            <CardTitle className="text-base">No measurements stored yet</CardTitle>
            <CardBody className="mx-auto mt-2 max-w-md">
              Run the Go measurement to compare a binary against its garbled build, or the JS
              measurement to see what a model can rebuild from the shipped bundle. Every run is stored
              under <code className="font-mono text-ivory">{results.dir}</code>.
            </CardBody>
          </Card>
        )}

        {results && results.rows.length > 0 && (
          <div className="space-y-5">
            {goRows.length > 0 && <KindTable kind="go" rows={goRows} />}
            {jsRows.length > 0 && <KindTable kind="js" rows={jsRows} />}
          </div>
        )}

        {results && (
          <div className="mt-4 flex flex-wrap items-baseline justify-between gap-2 text-[11px] text-ash">
            <span>
              Generated from {results.logs ?? results.runs.length} stored run log
              {(results.logs ?? results.runs.length) === 1 ? '' : 's'}
              {results.errors > 0 && ` · ${results.errors} could not measure and are not counted`}.
            </span>
            <code className="font-mono text-ash/80">{results.dir}</code>
          </div>
        )}

        {results?.warning && (
          <p className="mt-2 text-[11px] text-ash">
            One or more log files could not be read: {results.warning}
          </p>
        )}
      </div>

      <LabConsentDialog
        open={consentOpen}
        onOpenChange={setConsentOpen}
        provider={ai.state === 'ready' ? providerLabel(ai.ai.provider) : 'the cloud provider'}
        model={ai.state === 'ready' ? ai.ai.model : ''}
        busy={running !== null}
        onAccept={() => {
          setConsentOpen(false)
          void runKind('js', true)
        }}
      />
    </details>
  )
}
