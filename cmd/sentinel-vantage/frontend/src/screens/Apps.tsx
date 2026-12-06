import { useEffect, useRef, useState } from 'react'
import { AnimatePresence, motion } from 'motion/react'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { Button } from '../components/ui/button'
import { Badge } from '../components/ui/badge'
import { Card, CardBody, CardHeader, CardTitle } from '../components/ui/card'
import { api } from '../lib/api'
import { openExternal } from '../lib/openExternal'
import type { AppView } from '../lib/useApps'
import type { CoreStatus } from '../lib/useCore'
import { cn } from '../lib/utils'

export function Apps({
  apps,
  status,
  error,
  coreError,
  onAdd,
  onRemove,
  onScan,
  onRestore,
}: {
  apps: AppView[]
  status: CoreStatus
  error: string | null
  coreError?: string | null
  onAdd: () => void
  onRemove: (id: number) => void
  onScan: (id: number) => void
  onRestore: (app: AppView) => void
}) {
  const [removing, setRemoving] = useState<AppView | null>(null)
  /** Last scan per app id, or null when the app was never scanned. */
  const [summaries, setSummaries] = useState<Record<number, ScanSummary | null>>({})
  /** The app removed in this session, held just long enough to undo it. */
  const [undo, setUndo] = useState<AppView | null>(null)
  const undoTimer = useRef<number | undefined>(undefined)

  useEffect(
    () => () => {
      if (undoTimer.current) window.clearTimeout(undoTimer.current)
    },
    [],
  )

  useEffect(() => {
    let alive = true
    if (apps.length === 0) {
      setSummaries({})
      return
    }
    Promise.all(
      apps.map(async (app) => {
        try {
          const report = await api.report(app.id)
          const critical = report.findings.filter((f) => f.severity === 'critical').length
          const high = report.findings.filter((f) => f.severity === 'high').length
          return [app.id, { score: report.score, scannedAt: report.scannedAt, critical, high }] as const
        } catch {
          return [app.id, null] as const
        }
      }),
    ).then((entries) => {
      if (alive) setSummaries(Object.fromEntries(entries))
    })
    return () => {
      alive = false
    }
  }, [apps])

  return (
    <>
      <div className="mb-6">
        <p className="text-[13px] leading-[1.55] text-ash">
          Everything Sentinel protects. Add a link for a zero-setup scan, a folder for the full pass.
        </p>
      </div>

      {status !== 'online' && (
        <div className="mb-5 rounded-md bg-basalt px-4 py-3 text-[13px] text-ash ring-1 ring-inset ring-white/[0.06]">
          <span className="font-medium text-ivory">Vantage core is not running.</span> The app list
          lives in the core's store on <code className="font-mono text-ivory">:7710</code>; start the
          app with <code className="font-mono text-ivory">make dev</code> and this screen fills in.
          {coreError && <div className="mt-1 font-mono text-[11px] text-ash-dim">{coreError}</div>}
        </div>
      )}

      {error && (
        <div className="mb-5 rounded-md bg-basalt px-4 py-3 text-[13px] text-ember ring-1 ring-inset ring-ember/40">
          {error}
        </div>
      )}

      {status === 'online' && apps.length > 0 && (
        <div className="mb-5 grid grid-cols-2 gap-4 md:grid-cols-4">
          {[
            ['Apps protected', apps.length],
            ['Live URLs', apps.filter((a) => a.isURL).length],
            ['Source folders', apps.filter((a) => !a.isURL).length],
            [
              'Needs attention',
              Object.values(summaries).filter((s) => s && (s.critical > 0 || s.high > 0)).length,
            ],
          ].map(([label, value]) => (
            <div key={label} className="rounded-lg bg-basalt/70 p-4 ring-1 ring-inset ring-white/[0.06]">
              <div className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">{label}</div>
              <div className="mt-1.5 font-mono text-[26px] leading-none tabular-nums text-ivory">
                {value}
              </div>
            </div>
          ))}
        </div>
      )}

      {status === 'online' && apps.length === 0 ? (
        <Card className="border border-dashed border-seam/80 py-16 text-center">
          <CardTitle className="text-[15px]">No apps yet</CardTitle>
          <CardBody className="mx-auto mt-2 max-w-[46ch] text-[13px]">
            Add the app you want to protect. Start with the one you would hate to see cloned: a quote
            tool, an internal dashboard, a product you ship.
          </CardBody>
          <Button variant="primary" className="mt-5" onClick={onAdd}>
            Add your first app
          </Button>
        </Card>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          <AnimatePresence initial={false}>
            {apps.map((app) => (
              <motion.div
                key={app.id}
                layout
                exit={{ opacity: 0, scale: 0.98 }}
                transition={{ duration: 0.16, ease: 'easeOut' }}
                className="min-w-0"
              >
            <Card>
              <CardHeader>
                <div className="min-w-0">
                  <CardTitle>{app.name}</CardTitle>
                  <p className="mt-1 truncate font-mono text-[11px] text-ash" title={app.target}>
                    {app.target}
                  </p>
                </div>
                <Badge tone="ash">{app.kindLabel}</Badge>
              </CardHeader>
              <CardBody>
                <ScanState summary={summaries[app.id]} />
                <p className="mb-4 mt-2 text-[11px] text-ash-dim">
                  Recommended: Dragnet · Perimeter · Tripwire
                </p>
                <div className="flex gap-2">
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={status !== 'online'}
                    onClick={() => onScan(app.id)}
                  >
                    Scan
                  </Button>
                  {app.isURL && (
                    <Button variant="secondary" size="sm" onClick={() => openExternal(app.target)}>
                      Open
                    </Button>
                  )}
                  <Button variant="ghost" size="sm" onClick={() => setRemoving(app)}>
                    Remove
                  </Button>
                </div>
                <p className="mt-3 text-[11px] text-ash-dim">
                  {app.isURL
                    ? 'Open jumps to the live app.'
                    : 'Stored from the core, nothing leaves this machine.'}
                </p>
              </CardBody>
            </Card>
              </motion.div>
            ))}
          </AnimatePresence>
        </div>
      )}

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
          className="fixed bottom-6 left-1/2 z-50 flex -translate-x-1/2 items-center gap-4 rounded-md bg-raised px-4 py-2.5 text-[13px] text-ivory ring-1 ring-inset ring-white/[0.08] [animation:toast-in_180ms_cubic-bezier(0.23,1,0.32,1)]"
        >
          <span>{undo.name} removed</span>
          <button
            type="button"
            className="rounded text-[13px] font-medium text-gold transition-colors hover:text-gold-bright focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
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


type ScanSummary = { score: number; scannedAt: string; critical: number; high: number }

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

function ScanState({ summary }: { summary: ScanSummary | null | undefined }) {
  if (summary === null) {
    return <p className="text-[11px] text-ash-dim">Never scanned</p>
  }
  if (summary === undefined) {
    return <p className="text-[11px] text-ash-dim">Checking last scan…</p>
  }
  const open = summary.critical + summary.high
  return (
    <p className="flex items-center gap-2 text-[11px] text-ash">
      <span
        aria-hidden
        className={cn(
          'size-1.5 rounded-full',
          summary.critical > 0 ? 'bg-ember' : summary.high > 0 ? 'bg-ember/70' : 'bg-ash/40',
        )}
      />
      {open > 0 ? `${open} to review` : 'No critical findings'}
      <span className="text-ash-dim">· score {summary.score} · scanned {ago(summary.scannedAt)}</span>
    </p>
  )
}
