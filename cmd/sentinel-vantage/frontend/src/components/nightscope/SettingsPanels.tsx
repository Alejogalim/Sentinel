import { useEffect, useRef, useState } from 'react'
import { api, type NightscopeSettings } from '../../lib/api'
import { cn } from '../../lib/utils'
import { Badge } from '../ui/badge'
import { Button } from '../ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '../ui/card'

const input =
  'h-9 w-full border border-seam bg-void px-3 text-sm text-ivory placeholder:text-ash/60'

/** Discord/Slack delivery. The URL is a credential and is never echoed back. */
export function AlertsCard({
  settings,
  onSaved,
  onProblem,
}: {
  settings: NightscopeSettings | null
  onSaved: (next: NightscopeSettings) => void
  onProblem: (message: string) => void
}) {
  const [webhook, setWebhook] = useState('')
  const [busy, setBusy] = useState<'save' | 'test' | 'clear' | null>(null)
  const [note, setNote] = useState<{ ok: boolean; text: string } | null>(null)

  async function save(clear = false) {
    if (busy) return
    setBusy(clear ? 'clear' : 'save')
    setNote(null)
    try {
      const next = await api.nightscopeSave(
        clear
          ? { clearWebhook: true }
          : webhook.trim()
            ? { webhookURL: webhook.trim() }
            : {},
      )
      setWebhook('')
      onSaved(next)
      setNote({
        ok: true,
        text: clear ? 'Webhook removed.' : 'Webhook saved.',
      })
    } catch (e) {
      const text = e instanceof Error ? e.message : 'The webhook could not be saved.'
      setNote({ ok: false, text })
      onProblem(text)
    } finally {
      setBusy(null)
    }
  }

  async function test() {
    if (busy) return
    setBusy('test')
    setNote(null)
    try {
      const res = await api.nightscopeTestWebhook()
      setNote({ ok: true, text: `Test alert delivered to ${res.webhookHost}.` })
    } catch (e) {
      const text = e instanceof Error ? e.message : 'The test alert could not be sent.'
      setNote({ ok: false, text })
    } finally {
      setBusy(null)
    }
  }

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Alerts</CardTitle>
          <p className="mt-1 text-[12px] leading-snug text-ash">
            A canary hit is sent once. Without a webhook, hits still appear here.
          </p>
        </div>
        {settings?.hasWebhook ? (
          <Badge tone="gold">{settings.webhookHost}</Badge>
        ) : (
          <Badge tone="ash">off</Badge>
        )}
      </CardHeader>
      <CardBody className="space-y-3">
        <div>
          <label
            htmlFor="nightscope-webhook"
            className="mb-1.5 block text-[10px] uppercase tracking-widest text-ash"
          >
            Discord or Slack webhook
          </label>
          <input
            id="nightscope-webhook"
            type="password"
            value={webhook}
            onChange={(e) => setWebhook(e.target.value)}
            placeholder={
              settings?.hasWebhook
                ? `${settings.webhookHost} — stored; type a new URL to replace it`
                : 'https://discord.com/api/webhooks/… or a Slack webhook'
            }
            spellCheck={false}
            autoComplete="off"
            className={input}
          />
          <p className="mt-1.5 text-[11px] leading-snug text-ash/70">
            Discord: Server Settings → Integrations → Webhooks. Slack: Incoming Webhooks. The URL
            is a credential; Sentinel stores it locally and never sends it back to the screen.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="primary"
            size="sm"
            onClick={() => void save()}
            loading={busy === 'save'}
            disabled={busy !== null}
          >
            Save webhook
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void test()}
            loading={busy === 'test'}
            disabled={busy !== null || !settings?.hasWebhook}
          >
            Send test alert
          </Button>
          {settings?.hasWebhook && (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => void save(true)}
              loading={busy === 'clear'}
              disabled={busy !== null}
            >
              Remove
            </Button>
          )}
        </div>
        {note && (
          <p role="status" className={cn('text-xs', note.ok ? 'text-verdigris' : 'text-amber')}>
            {note.text}
          </p>
        )}
      </CardBody>
    </Card>
  )
}

/** Schedule and the advanced scope fields. Tokens live in the source cards. */
export function ScheduleCard({
  settings,
  nextSweep,
  onSaved,
  onProblem,
}: {
  settings: NightscopeSettings | null
  nextSweep: string
  onSaved: (next: NightscopeSettings) => void
  onProblem: (message: string) => void
}) {
  const [interval, setInterval] = useState('6')
  const [ignore, setIgnore] = useState('')
  const [own, setOwn] = useState('')
  const [busy, setBusy] = useState(false)
  const [note, setNote] = useState<string | null>(null)
  const synced = useRef(false)

  useEffect(() => {
    if (!settings || synced.current) return
    synced.current = true
    setInterval(String(settings.intervalHours))
    setIgnore((settings.ignoreRepos ?? []).join(', '))
    setOwn((settings.ownListings ?? []).join(', '))
  }, [settings])

  async function save() {
    if (busy) return
    setBusy(true)
    setNote(null)
    try {
      const next = await api.nightscopeSave({
        intervalHours: Number(interval) || 6,
        ignoreRepos: ignore
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        ownListings: own
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      })
      onSaved(next)
      setNote('Schedule saved.')
    } catch (e) {
      const text = e instanceof Error ? e.message : 'The schedule could not be saved.'
      setNote(text)
      onProblem(text)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Schedule and scope</CardTitle>
          <p className="mt-1 text-[12px] leading-snug text-ash">
            Sweeps run while Vantage is open. {nextSweep}
          </p>
        </div>
      </CardHeader>
      <CardBody className="space-y-3">
        <div className="flex flex-wrap items-end gap-3">
          <div>
            <label
              htmlFor="nightscope-interval"
              className="mb-1.5 block text-[10px] uppercase tracking-widest text-ash"
            >
              Sweep every (hours)
            </label>
            <input
              id="nightscope-interval"
              type="number"
              min={1}
              max={8760}
              value={interval}
              onChange={(e) => setInterval(e.target.value)}
              className="h-9 w-24 border border-seam bg-void px-3 text-sm text-ivory"
            />
          </div>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void save()}
            loading={busy}
          >
            Save schedule
          </Button>
        </div>

        <details className="border-t border-seam/60 pt-3">
          <summary className="cursor-pointer text-[11px] uppercase tracking-widest text-ash hover:text-ivory">
            Advanced scope
          </summary>
          <div className="mt-3 space-y-3">
            <div>
              <label
                htmlFor="nightscope-ignore"
                className="mb-1.5 block text-[10px] uppercase tracking-widest text-ash"
              >
                Ignored repositories
              </label>
              <input
                id="nightscope-ignore"
                value={ignore}
                onChange={(e) => setIgnore(e.target.value)}
                placeholder="owner/repo, owner/other"
                spellCheck={false}
                className={input}
              />
              <p className="mt-1.5 text-[11px] leading-snug text-ash/70">
                Repositories Nightscope must never report a hit from. Sentinel’s own source is
                ignored by default.
              </p>
            </div>
            <div>
              <label
                htmlFor="nightscope-own"
                className="mb-1.5 block text-[10px] uppercase tracking-widest text-ash"
              >
                Your own App Store listings
              </label>
              <input
                id="nightscope-own"
                value={own}
                onChange={(e) => setOwn(e.target.value)}
                placeholder="track id or exact seller name, comma-separated"
                spellCheck={false}
                className={input}
              />
              <p className="mt-1.5 text-[11px] leading-snug text-ash/70">
                Listings the lookalike search should skip: your own app-store id or seller name.
              </p>
            </div>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void save()}
              loading={busy}
            >
              Save advanced scope
            </Button>
          </div>
        </details>
        {note && <p role="status" className="text-xs text-ash">{note}</p>}
      </CardBody>
    </Card>
  )
}
