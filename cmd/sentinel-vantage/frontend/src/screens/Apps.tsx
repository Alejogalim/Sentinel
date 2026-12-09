import { useCallback, useEffect, useRef, useState } from 'react'
import { AnimatePresence, motion } from 'motion/react'
import { Trash2 } from 'lucide-react'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { ProtectEverything } from '../components/agent/ProtectEverything'
import { Button } from '../components/ui/button'
import { Badge } from '../components/ui/badge'
import { Card, CardBody, CardTitle } from '../components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '../components/ui/dialog'
import { api } from '../lib/api'
import { openExternal } from '../lib/openExternal'
import type { AppView } from '../lib/useApps'
import type { CoreStatus } from '../lib/useCore'
import { exposureBand, exposureOf, type ExposureBand } from '../lib/score'
import { cn } from '../lib/utils'

type Filter = 'all' | 'attention' | 'unscanned'

export function Apps({
  apps,
  status,
  error,
  coreError,
  onAdd,
  onRemove,
  onReview,
  onRestore,
}: {
  apps: AppView[]
  status: CoreStatus
  error: string | null
  coreError?: string | null
  onAdd: () => void
  onRemove: (id: number) => void
  onReview: (id: number) => void
  onRestore: (app: AppView) => void
}) {
  const [removing, setRemoving] = useState<AppView | null>(null)
  /** The app whose pending work is open in the one-session dialog. */
  const [protecting, setProtecting] = useState<AppView | null>(null)
  const [filter, setFilter] = useState<Filter>('all')
  const [scanningId, setScanningId] = useState<number | null>(null)
  const [scanError, setScanError] = useState<string | null>(null)
  /** Last scan per app id, or null when the app was never scanned. */
  const [summaries, setSummaries] = useState<Record<number, ScanSummary | null>>({})
  const [ready, setReady] = useState(false)
  const cache = useRef<{ key: string; at: number; data: Record<number, ScanSummary | null> } | null>(
    null,
  )
  /** The app removed in this session, held just long enough to undo it. */
  const [undo, setUndo] = useState<AppView | null>(null)
  const undoTimer = useRef<number | undefined>(undefined)

  useEffect(
    () => () => {
      if (undoTimer.current) window.clearTimeout(undoTimer.current)
    },
    [],
  )

  const loadSummaries = useCallback(
    async (force = false) => {
      if (apps.length === 0) {
        setSummaries({})
        setReady(true)
        return
      }
      const key = apps.map((a) => a.id).join(',')
      if (!force && cache.current?.key === key && Date.now() - cache.current.at < 30_000) {
        setSummaries(cache.current.data)
        setReady(true)
        return
      }
      const entries = await Promise.all(
        apps.map(async (app) => {
          try {
            const report = await api.report(app.id)
            const critical = report.findings.filter((f) => f.severity === 'critical').length
            const high = report.findings.filter((f) => f.severity === 'high').length
            return [
              app.id,
              {
                exposure: exposureOf(report),
                band: exposureBand(report),
                scannedAt: report.scannedAt,
                critical,
                high,
                total: report.findings.length,
              },
            ] as const
          } catch {
            return [app.id, null] as const
          }
        }),
      )
      const data = Object.fromEntries(entries)
      cache.current = { key, at: Date.now(), data }
      setSummaries(data)
      setReady(true)
    },
    [apps],
  )

  useEffect(() => {
    void loadSummaries()
  }, [loadSummaries])

  async function scan(app: AppView) {
    setScanningId(app.id)
    setScanError(null)
    try {
      await api.scan(app.id)
      await loadSummaries(true)
    } catch (e) {
      setScanError((e as Error).message)
    } finally {
      setScanningId(null)
    }
  }

  const attention = Object.values(summaries).filter((s) => s && (s.critical > 0 || s.high > 0))
  const unscanned = apps.filter((a) => summaries[a.id] === null)
  const openFindings = Object.values(summaries).reduce((n, s) => n + (s ? s.total : 0), 0)
  const tiles: { key: Filter; label: string; value: number | string; on: boolean }[] = [
    { key: 'attention', label: 'Needs attention', value: ready ? attention.length : '—', on: filter === 'attention' },
    { key: 'unscanned', label: 'Never scanned', value: ready ? unscanned.length : '—', on: filter === 'unscanned' },
    { key: 'all', label: 'Open findings', value: ready ? openFindings : '—', on: filter === 'all' },
  ]

  const shown = apps.filter((a) => {
    const s = summaries[a.id]
    if (filter === 'attention') return Boolean(s && (s.critical > 0 || s.high > 0))
    if (filter === 'unscanned') return s === null
    return true
  })

  return (
    <>
      <div className="mb-5">
        <p className="text-[13px] leading-[1.55] text-ash">
          Everything Sentinel protects. Add a link for a zero-setup scan, a folder for the full pass.
        </p>
      </div>

      {status !== 'online' && (
        <div className="mb-5 border border-gold/60 bg-void p-8 text-[13px] text-ash">
          <span className="font-medium text-ivory">Vantage core is not running.</span> The app list
          lives in the core's store on <code className="font-mono text-ivory">:7710</code>; start the
          app with <code className="font-mono text-ivory">make dev</code> and this screen fills in.
          {coreError && <div className="mt-1 font-mono text-[11px] text-ash">{coreError}</div>}
        </div>
      )}

      {(error || scanError) && (
        <div className="mb-5 rounded-md bg-basalt px-4 py-3 text-[13px] text-ember ring-1 ring-inset ring-ember/40">
          {error || scanError}
        </div>
      )}

      {status === 'online' && apps.length > 0 && (
        <div className="mb-16 mt-10 grid grid-cols-3 gap-4">
          {tiles.map((tile) => (
            <button
              key={tile.label}
              type="button"
              aria-pressed={tile.on}
              onClick={() => setFilter(tile.key)}
              className={cn(
                'border-t p-6 text-left transition-colors',
                tile.on ? 'border-gold' : 'border-gold/50 hover:border-gold/80',
              )}
            >
              <div className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">
                {tile.label}
              </div>
              <div className="mt-1.5 font-mono text-[26px] leading-none tabular-nums text-ivory">
                {tile.value}
              </div>
            </button>
          ))}
        </div>
      )}

      {status === 'online' && apps.length === 0 ? (
        <Card className="py-16 text-center">
          <CardTitle className="text-[15px]">No apps yet</CardTitle>
          <CardBody className="mx-auto mt-2 max-w-[46ch] text-[13px]">
            Add the app you want to protect. Start with the one you would hate to see cloned: a quote
            tool, an internal dashboard, a product you ship.
          </CardBody>
          <Button variant="primary" className="mt-5" onClick={onAdd}>
            Add your first app
          </Button>
        </Card>
      ) : shown.length === 0 ? (
        <Card className="py-12 text-center">
          <CardTitle className="text-[15px]">
            {filter === 'attention'
              ? 'Nothing needs attention'
              : filter === 'unscanned'
                ? 'Every app has been scanned'
                : 'No apps'}
          </CardTitle>
          <CardBody className="mx-auto mt-2 max-w-[46ch] text-[13px]">
            {filter === 'all' ? 'Add an app to get started.' : 'Clear the filter to see every app.'}
          </CardBody>
          {filter !== 'all' && (
            <Button variant="secondary" size="sm" className="mt-4" onClick={() => setFilter('all')}>
              Show all
            </Button>
          )}
        </Card>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          <AnimatePresence initial={false}>
            {shown.map((app) => {
              const summary = summaries[app.id]
              const open = summary ? summary.critical + summary.high : 0
              const band = summary ? summary.band : null
              const tone = band ? band.badge : 'ash'
              const stateLabel = band ? band.label : 'Not scanned'
              // A protected app opens through its gateway; the URL comes from the
              // app list, so the screen makes no per-app request for it.
              const protectedUrl = app.perimeter === 'connected' ? app.protectedUrl : undefined
              return (
                <motion.div
                  key={app.id}
                  layout
                  exit={{ opacity: 0, scale: 0.98 }}
                  transition={{ duration: 0.16, ease: 'easeOut' }}
                  className="min-w-0"
                >
                  <Card className="relative">
                    <Badge tone={tone} className="absolute right-0 top-0 border-r-0 border-t-0 px-5 py-2.5">
                      {stateLabel}
                    </Badge>
                    <div className="min-w-0">
                      <div className="text-[15px] font-semibold text-ivory">{app.name}</div>
                      <p className="mt-1 truncate font-mono text-[11px] text-ash" title={app.target}>
                        {app.target}
                        <span className="text-ash-dim"> · {app.kindLabel}</span>
                      </p>
                    </div>

                    <div className="mt-4">
                      <div
                        className={cn(
                          'font-mono text-[22px] leading-none tabular-nums',
                          summary ? summary.band.tone : 'text-ivory',
                        )}
                      >
                        {summary ? (summary.exposure ?? 'Not measured') : '—'}
                      </div>
                      <div className="mt-1 text-[10px] uppercase tracking-[0.08em] text-ash-dim">
                        {summary ? (summary.exposure === null ? 'nothing readable' : 'exposure') : 'not scanned'}
                      </div>
                      <div className="mt-1 text-[11px] text-ash">
                        {summary
                          ? summary.exposure === null
                            ? 'Nothing readable to score'
                            : open > 0
                              ? `${open} to review · ${summary.total} findings`
                              : `No critical findings · ${summary.total} total`
                          : 'Never scanned'}
                        {summary && (
                          <span className="text-ash-dim"> · Scanned {ago(summary.scannedAt)}</span>
                        )}
                      </div>
                    </div>

                    <div className="mt-4 flex flex-wrap items-center gap-2">
                      {open > 0 ? (
                        <Button variant="primary" size="sm" onClick={() => onReview(app.id)}>
                          Review {open}
                        </Button>
                      ) : (
                        <Button
                          variant="primary"
                          size="sm"
                          loading={scanningId === app.id}
                          disabled={status !== 'online'}
                          onClick={() => void scan(app)}
                        >
                          {summary ? 'Re-scan' : 'Scan'}
                        </Button>
                      )}
                      {(app.url || protectedUrl) && (
                        <span className="flex min-w-0 items-center gap-1.5">
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => openExternal(protectedUrl || app.url!)}
                          >
                            Open
                          </Button>
                          {protectedUrl && (
                            <span className="text-[10px] uppercase tracking-wide text-verdigris">
                              via Perimeter
                            </span>
                          )}
                        </span>
                      )}
                      {app.hasFolder && (
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={status !== 'online'}
                          onClick={() => setProtecting(app)}
                        >
                          Protect with my agent
                        </Button>
                      )}
                      <Button
                        variant="ghost"
                        size="icon"
                        aria-label={`Remove ${app.name}`}
                        title="Remove"
                        onClick={() => setRemoving(app)}
                      >
                        <Trash2 />
                      </Button>
                    </div>
                  </Card>
                </motion.div>
              )
            })}
          </AnimatePresence>
        </div>
      )}

      <Dialog
        open={protecting !== null}
        onOpenChange={(open) => {
          if (!open) setProtecting(null)
        }}
      >
        {protecting && (
          <DialogContent
            aria-describedby="protect-everything-desc"
            className="w-[min(640px,calc(100vw-2rem))]"
          >
            <DialogTitle>Protect {protecting.name} with my agent</DialogTitle>
            <DialogDescription id="protect-everything-desc">
              One session with your agent, covering everything still to do for this app. Sentinel
              still signs, publishes, measures and verifies; your agent only writes in the repo.
            </DialogDescription>
            <div className="mt-4">
              <ProtectEverything appId={protecting.id} appName={protecting.name} />
            </div>
          </DialogContent>
        )}
      </Dialog>

      <ConfirmDialog
        open={removing !== null}
        onOpenChange={(open) => {
          if (!open) setRemoving(null)
        }}
        title="Remove this app?"
        description={
          removing
            ? `${removing.name} leaves Sentinel's store. Its findings, drafts and snapshots stay on disk until you delete them.`
            : ''
        }
        confirmLabel="Remove app"
        onConfirm={() => {
          if (!removing) return
          const gone = removing
          onRemove(gone.id)
          setRemoving(null)
          setUndo(gone)
          if (undoTimer.current) window.clearTimeout(undoTimer.current)
          undoTimer.current = window.setTimeout(() => setUndo(null), 6000)
        }}
      />

      {undo && (
        <div
          role="status"
          className="fixed bottom-6 left-1/2 z-50 flex -translate-x-1/2 items-center gap-4 rounded-md bg-raised px-4 py-2.5 text-[13px] text-ivory [animation:toast-in_180ms_cubic-bezier(0.23,1,0.32,1)]"
        >
          <span>{undo.name} removed</span>
          <button
            type="button"
            className="min-h-6 rounded px-1 text-[13px] font-medium text-gold transition-colors hover:text-gold-bright focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
            onClick={() => {
              if (undoTimer.current) window.clearTimeout(undoTimer.current)
              onRestore(undo)
              setUndo(null)
            }}
          >
            Undo
          </button>
        </div>
      )}
    </>
  )
}

type ScanSummary = {
  exposure: number | null
  band: ExposureBand
  scannedAt: string
  critical: number
  high: number
  total: number
}

/** How long ago a scan ran, in the smallest useful unit. */
function ago(iso: string): string {
  const ms = Date.now() - new Date(iso).getTime()
  if (!Number.isFinite(ms) || ms < 0) return 'just now'
  const minutes = Math.floor(ms / 60000)
  if (minutes < 1) return 'just now'
  if (minutes < 60) return `${minutes} min ago`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours}h ago`
  return `${Math.floor(hours / 24)}d ago`
}
