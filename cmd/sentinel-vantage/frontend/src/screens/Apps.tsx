import { useState } from 'react'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { Button } from '../components/ui/button'
import { Badge } from '../components/ui/badge'
import { Card, CardBody, CardHeader, CardTitle } from '../components/ui/card'
import { openExternal } from '../lib/openExternal'
import type { AppView } from '../lib/useApps'
import type { CoreStatus } from '../lib/useCore'

export function Apps({
  apps,
  status,
  error,
  coreError,
  onAdd,
  onRemove,
  onScan,
}: {
  apps: AppView[]
  status: CoreStatus
  error: string | null
  coreError?: string | null
  onAdd: () => void
  onRemove: (id: number) => void
  onScan: (id: number) => void
}) {
  const [removing, setRemoving] = useState<AppView | null>(null)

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
          {apps.map((app) => (
            <Card key={app.id}>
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
                <p className="mb-4 text-[11px] text-ash-dim">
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
          ))}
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
          if (removing) onRemove(removing.id)
          setRemoving(null)
        }}
      />
    </>
  )
}
