import { Badge } from '../components/ui/badge'
import { Card, CardBody, CardHeader, CardTitle } from '../components/ui/card'
import type { CoreStatus } from '../lib/useCore'
import type { EventsStatus } from '../lib/useEvents'

export function Settings({
  status,
  version,
  events,
  eventCount,
}: {
  status: CoreStatus
  version?: string
  events: EventsStatus
  eventCount: number
}) {
  const rows: [string, string][] = [
    ['Core API', status === 'online' ? `online${version ? ` · ${version}` : ''}` : 'not running'],
    ['Core endpoint', 'http://localhost:7710'],
    ['Event stream', events === 'live' ? `live · ${eventCount} received` : events],
    ['Perimeter proxy', 'http://localhost:8000'],
    ['Perimeter admin', 'http://localhost:7701'],
    ['Nucleus', 'http://localhost:7700'],
  ]

  return (
    <>
      <div className="mb-6">
        <h1 className="text-xl font-semibold">Settings</h1>
        <p className="mt-1 text-sm text-ash">Where Vantage talks to the rest of Sentinel.</p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Local services</CardTitle>
          <Badge tone={status === 'online' ? 'verdigris' : 'ash'}>
            {status === 'online' ? 'connected' : 'offline'}
          </Badge>
        </CardHeader>
        <CardBody>
          <dl className="grid gap-y-2 text-sm">
            {rows.map(([k, v]) => (
              <div key={k} className="flex justify-between gap-6 border-b border-seam/60 pb-2 last:border-0">
                <dt className="text-ash">{k}</dt>
                <dd className="font-mono text-xs text-ivory">{v}</dd>
              </div>
            ))}
          </dl>
        </CardBody>
      </Card>

      <p className="mt-4 max-w-2xl text-xs text-ash/80">
        AI provider and privacy controls land with the model settings screen; the licence and plan
        live on Overclock. Until then the core reads{' '}
        <code className="font-mono text-ivory">SENTINEL_AI_*</code> from its environment.
      </p>
    </>
  )
}
