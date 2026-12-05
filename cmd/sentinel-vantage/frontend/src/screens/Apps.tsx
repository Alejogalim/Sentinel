import { Button } from '../components/ui/button'
import { Badge } from '../components/ui/badge'
import { Card, CardBody, CardHeader, CardTitle } from '../components/ui/card'
import type { App } from '../lib/api'
import type { CoreStatus } from '../lib/useCore'

const recommended = ['Dragnet scan', 'Perimeter', 'Tripwire']

export function Apps({
  apps,
  status,
  onAdd,
  onRemove,
}: {
  apps: App[]
  status: CoreStatus
  onAdd: () => void
  onRemove: (id: string) => void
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
        <Button variant="primary" onClick={onAdd}>
          Add app
        </Button>
      </div>

      {status !== 'online' && (
        <div className="mb-5 rounded-md border border-seam bg-basalt px-4 py-3 text-sm text-ash">
          <span className="font-medium text-ivory">Vantage core is not running.</span> The list below
          is stored locally until the Go core on <code className="font-mono text-ivory">:7710</code>{' '}
          answers.
        </div>
      )}

      {apps.length === 0 ? (
        <Card className="items-center py-14 text-center">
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
                <div>
                  <CardTitle>{app.name}</CardTitle>
                  <p className="mt-1 font-mono text-xs text-ash">{app.target}</p>
                </div>
                <Badge tone="ash">{app.kind === 'url' ? 'live URL' : 'source folder'}</Badge>
              </CardHeader>
              <CardBody>
                <div className="mb-4 flex flex-wrap gap-1.5">
                  {recommended.map((p) => (
                    <Badge key={p} tone={(app.protections ?? []).includes(p) ? 'gold' : 'ash'}>
                      {p}
                    </Badge>
                  ))}
                </div>
                <div className="flex gap-2">
                  <Button variant="primary" size="sm" disabled={status !== 'online'}>
                    Scan
                  </Button>
                  <Button variant="ghost" size="sm" onClick={() => onRemove(app.id)}>
                    Remove
                  </Button>
                </div>
              </CardBody>
            </Card>
          ))}
        </div>
      )}
    </>
  )
}
