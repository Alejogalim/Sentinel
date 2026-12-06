import { useCallback, useEffect, useRef, useState } from 'react'
import { AnimatePresence, motion } from 'motion/react'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { Button } from '../components/ui/button'
import { Badge } from '../components/ui/badge'
import { Card, CardBody, CardTitle } from '../components/ui/card'
import { api } from '../lib/api'
import { openExternal } from '../lib/openExternal'
import type { AppView } from '../lib/useApps'
import type { CoreStatus } from '../lib/useCore'
import { copyabilityBand, copyabilityOf } from '../lib/score'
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
                score: report.score,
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

  // Refresh when the set of apps changes, and after a scan. The 5s app poll
  // rebuilds the array every tick; the 30s cache keeps that from becoming a
  // report request storm.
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
        <div className="grid gap-4 md:grid-cols-2">
          {apps.map((app) => (
            <Card key={app.id}>
              <CardHeader>
                <div className="min-w-0">
                  <CardTitle>{app.name}</CardTitle>
                  <p className="mt-1 truncate font-mono text-xs text-ash" title={app.target}>
                    {app.target}
                  </p>
                </div>
                <Badge tone="ash">{app.kindLabel}</Badge>
              </CardHeader>
              <CardBody>
                <p className="mb-4 text-xs text-ash/80">
                  Recommended: Dragnet · Perimeter · Tripwire
                </p>
                <div className="flex gap-2">
                  <Button variant="primary" size="sm" disabled>
                    Scan
                  </Button>
                  {app.url && (
                    <Button variant="secondary" size="sm" onClick={() => openExternal(app.url!)}>
                      Open
                    </Button>
                  )}
                  <Button variant="ghost" size="sm" onClick={() => onRemove(app.id)}>
                    Remove
                  </Button>
                </div>
                <p className="mt-3 text-[11px] text-ash/70">
                  {app.url && app.root
                    ? 'The URL is what Vantage attacks; the folder is what a fix patches.'
                    : app.url
                      ? 'Open jumps to the live app. Add the source folder to let a fix patch it.'
                      : 'Scanning this folder reads the code on this machine.'}
                </p>
              </CardBody>
            </Card>
          ))}
        </div>
      )}
    </>
  )
}

type ScanSummary = {
  score: number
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
