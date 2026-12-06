import { Check, Copy } from 'lucide-react'
import { useRef, useState } from 'react'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '../components/ui/card'
import { copyText } from '../lib/clipboard'
import { useAIStatus } from '../lib/useAIStatus'
import type { CoreStatus } from '../lib/useCore'
import type { EventsStatus } from '../lib/useEvents'
import { cn } from '../lib/utils'

type Mode = 'simple' | 'advanced'

export function Settings({
  status,
  version,
  events,
  eventCount,
  mode,
  onModeChange,
}: {
  status: CoreStatus
  version?: string
  events: EventsStatus
  eventCount: number
  mode: Mode
  onModeChange: (mode: Mode) => void
}) {
  const online = status === 'online'
  const ai = useAIStatus(status)
  const [copied, setCopied] = useState(false)
  const timer = useRef<number | undefined>(undefined)

  const diagnostics = [
    `core: ${online ? `online ${version ?? ''}`.trim() : 'offline'}`,
    'endpoint: http://localhost:7710',
    `events: ${events} · ${eventCount} received`,
    'perimeter proxy: http://localhost:8000',
    'perimeter admin: http://localhost:7701',
    'nucleus: http://localhost:7700',
    `ai: ${
      ai.state === 'ready'
        ? `${ai.ai.provider} ${ai.ai.model} (${ai.ai.local ? 'local' : 'cloud'})`
        : ai.state === 'checking'
          ? 'checking'
          : ai.message
    }`,
  ].join('\n')

  async function copyDiagnostics() {
    const ok = await copyText(diagnostics)
    setCopied(ok)
    if (timer.current) window.clearTimeout(timer.current)
    timer.current = window.setTimeout(() => setCopied(false), 1600)
  }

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

  const tiles: [string, string][] = [
    ['Events', String(eventCount)],
    ['Services', String(groups[1].rows.length)],
    ['Version', version ?? '—'],
  ]

  return (
    <>
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <p className="text-[13px] leading-[1.55] text-ash">
          Where Vantage talks to the rest of Sentinel.
        </p>
        <Button variant="secondary" size="sm" onClick={() => void copyDiagnostics()}>
          {copied ? <Check aria-hidden /> : <Copy aria-hidden />}
          {copied ? 'Copied' : 'Copy diagnostics'}
        </Button>
      </div>

      <div className="mb-5 grid grid-cols-3 gap-4">
        {tiles.map(([label, value]) => (
          <div key={label} className="rounded-lg bg-panel p-4">
            <div className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">{label}</div>
            <div className="mt-1.5 font-mono text-[26px] leading-none tabular-nums text-ivory">
              {value}
            </div>
          </div>
        ))}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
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
                    className="flex justify-between gap-6 pb-2 last:pb-0"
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
            <div>
              <CardTitle>Detail level</CardTitle>
              <p className="mt-1 text-[12px] leading-snug text-ash">
                {mode === 'simple'
                  ? 'One primary action per screen. Expert adds raw JSON, models and linter rules.'
                  : 'Raw JSON, model choices and linter rules are visible. Simple hides them again.'}
              </p>
            </div>
          </CardHeader>
          <CardBody>
            <div
              className="inline-flex rounded-md border border-seam/60 p-0.5"
              role="radiogroup"
              aria-label="Detail level"
            >
              {(['simple', 'advanced'] as Mode[]).map((m) => (
                <button
                  key={m}
                  role="radio"
                  aria-checked={mode === m}
                  onClick={() => onModeChange(m)}
                  className={cn(
                    'rounded px-3 py-1 text-[12px] capitalize transition-colors',
                    mode === m ? 'bg-raised text-ivory' : 'text-ash hover:text-ivory',
                  )}
                >
                  {m === 'advanced' ? 'Expert' : 'Simple'}
                </button>
              ))}
            </div>
          </CardBody>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>AI provider</CardTitle>
            <Badge tone={ai.state === 'ready' && ai.ai.configured ? 'verdigris' : 'ash'}>
              {ai.state === 'ready'
                ? ai.ai.configured
                  ? 'configured'
                  : 'not configured'
                : ai.state === 'checking'
                  ? 'checking'
                  : 'unavailable'}
            </Badge>
          </CardHeader>
          <CardBody>
            {ai.state === 'ready' ? (
              <dl className="grid gap-y-2">
                <div className="flex justify-between gap-6 pb-2">
                  <dt className="text-[13px] text-ash">Provider</dt>
                  <dd className="font-mono text-[12px] text-ivory">{ai.ai.provider}</dd>
                </div>
                <div className="flex justify-between gap-6 pb-2">
                  <dt className="text-[13px] text-ash">Model</dt>
                  <dd className="font-mono text-[12px] text-ivory">{ai.ai.model}</dd>
                </div>
                <div className="flex justify-between gap-6">
                  <dt className="text-[13px] text-ash">Runs</dt>
                  <dd className="text-[12px] text-ivory">
                    {ai.ai.local ? 'on this machine' : 'in the cloud, on consent'}
                  </dd>
                </div>
              </dl>
            ) : (
              <p className="text-[13px] leading-snug text-ash">
                {ai.state === 'checking'
                  ? 'Asking the core for its provider…'
                  : `The core has no AI client: ${ai.message} The core reads SENTINEL_AI_* from its environment.`}
              </p>
            )}
          </CardBody>
        </Card>
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Diagnostics</CardTitle>
            <span className="text-[11px] text-ash-dim">what Copy diagnostics copies</span>
          </CardHeader>
          <CardBody>
            <pre className="max-h-32 overflow-auto whitespace-pre-wrap rounded bg-void/60 p-3 font-mono text-[11px] leading-relaxed text-ash">
              {diagnostics}
            </pre>
          </CardBody>
        </Card>
      </div>
    </>
  )
}
