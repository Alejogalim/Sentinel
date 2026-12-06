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
}: {
  apps: AppView[]
  status: CoreStatus
  error: string | null
  coreError?: string | null
  onAdd: () => void
  onRemove: (id: number) => void
}) {
  return (
    <>
      <div className="mb-6 flex items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold">Apps</h1>
          <p className="mt-1 text-sm text-ash">
            Everything Sentinel protects. Add a link for zero-setup scanning, a folder for the full
            treatment.
          </p>
        </div>
        <Button variant="primary" onClick={onAdd} disabled={status !== 'online'}>
          Add app
        </Button>
      </div>

      {status !== 'online' && (
        <div className="mb-5 rounded-md border border-seam bg-basalt px-4 py-3 text-sm text-ash">
          <span className="font-medium text-ivory">Vantage core is not running.</span> The app list
          lives in the core's store on <code className="font-mono text-ivory">:7710</code>; start the
          app with <code className="font-mono text-ivory">make dev</code> and this screen fills in.
          {coreError && <div className="mt-1 font-mono text-xs text-ash/70">{coreError}</div>}
        </div>
      )}

      {error && (
        <div className="mb-5 rounded-md border border-ember/40 bg-basalt px-4 py-3 text-sm text-ember">
          {error}
        </div>
      )}

      {status === 'online' && apps.length === 0 ? (
        <Card className="py-14 text-center">
          <CardTitle className="text-base">No apps yet</CardTitle>
          <CardBody className="mx-auto mt-2 max-w-md">
            Add the app you want to protect. Start with the one you would hate to see cloned: a
            quote tool, an internal dashboard, a product you ship.
          </CardBody>
          <Button variant="primary" className="mt-5" onClick={onAdd}>
            Add your first app
          </Button>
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
