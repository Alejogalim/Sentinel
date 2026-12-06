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
  const online = status === 'online'
  const groups: { title: string; note: string; rows: [string, string][] }[] = [
    {
      title: 'Core',
      note: 'The local daemon that owns apps, scans and snapshots. Nothing leaves this machine.',
      rows: [
        ['Status', online ? `online${version ? ` · ${version}` : ''}` : 'not running'],
        ['Endpoint', 'http://localhost:7710'],
        ['Event stream', events === 'live' ? `live · ${eventCount} received` : events],
      ],
    },
    {
      title: 'Services',
      note: 'What the core talks to while it works.',
      rows: [
        ['Perimeter proxy', 'http://localhost:8000'],
        ['Perimeter admin', 'http://localhost:7701'],
        ['Nucleus', 'http://localhost:7700'],
      ],
    },
  ]

  return (
    <>
      <div className="mb-6">
        <p className="text-[13px] leading-[1.55] text-ash">
          Where Vantage talks to the rest of Sentinel.
        </p>
      </div>

      <div className="max-w-2xl space-y-4">
        {groups.map((group) => (
          <Card key={group.title}>
            <CardHeader>
              <div>
                <CardTitle>{group.title}</CardTitle>
                <p className="mt-1 text-[12px] leading-snug text-ash">{group.note}</p>
              </div>
              {group.title === 'Core' && (
                <Badge tone={online ? 'verdigris' : 'ash'}>{online ? 'connected' : 'offline'}</Badge>
              )}
            </CardHeader>
            <CardBody>
              <dl className="grid gap-y-2">
                {group.rows.map(([k, v]) => (
                  <div
                    key={k}
                    className="flex justify-between gap-6 border-b border-seam/60 pb-2 last:border-0 last:pb-0"
                  >
                    <dt className="text-[13px] text-ash">{k}</dt>
                    <dd className="font-mono text-[12px] text-ivory">{v}</dd>
                  </div>
                ))}
              </dl>
            </CardBody>
          </Card>
        ))}

        <Card>
          <CardHeader>
            <CardTitle>Not configured here yet</CardTitle>
            <Badge tone="ash">later</Badge>
          </CardHeader>
          <CardBody>
            AI provider, license and privacy controls land with the model settings screen. Until then
            the core reads <code className="font-mono text-ivory">SENTINEL_AI_*</code> from its
            environment.
          </CardBody>
        </Card>
      </div>
    </>
  )
}
