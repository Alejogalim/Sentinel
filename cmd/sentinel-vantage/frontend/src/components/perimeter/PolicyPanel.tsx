import { useCallback, useState } from 'react'
import { ChevronDown } from 'lucide-react'
import {
  api,
  type PerimeterConfig,
  type PerimeterConfigPatch,
  type PerimeterLadder,
  type PerimeterRouteConfig,
} from '../../lib/api'
import { cn } from '../../lib/utils'
import { Button } from '../ui/button'
import { Select } from '../ui/select'
import { problemOf } from './format'

type Draft = {
  thresholds: string[]
  recordsPerSession: string
  recordsPerIpDay: string
  ladder: PerimeterLadder
  routes: PerimeterRouteConfig[]
}

const LADDER: { key: keyof PerimeterLadder; label: string; hint: string }[] = [
  { key: 'decoy_links', label: 'Decoy links', hint: 'Offer fake routes to flagged sessions' },
  { key: 'maze', label: 'Serve decoys', hint: 'Serve the approved Maze bundle to flagged sessions' },
  { key: 'tarpit', label: 'Tarpit', hint: 'Slow a level-3 session down' },
]

const inputClass =
  'h-9 w-full rounded-md border border-ash/40 bg-void px-3 text-[13px] text-ivory placeholder:text-ash disabled:opacity-60'

function draftOf(config: Partial<PerimeterConfig>): Draft {
  return {
    thresholds: (config.thresholds ?? []).map((n) => String(n)),
    recordsPerSession:
      config.budget?.records_per_session === undefined ? '' : String(config.budget.records_per_session),
    recordsPerIpDay:
      config.budget?.records_per_ip_day === undefined ? '' : String(config.budget.records_per_ip_day),
    ladder: { ...(config.ladder ?? { decoy_links: true, maze: true, tarpit: true }) },
    routes: (config.routes ?? []).map((r) => ({ prefix: r.prefix, mode: r.mode === 'api' ? 'api' : 'browser' })),
  }
}

/** What would change, or null when the draft is the config already on screen. */
function patchOf(config: Partial<PerimeterConfig>, draft: Draft): PerimeterConfigPatch | null {
  const thresholds = draft.thresholds.map(Number)
  const recordsText = draft.recordsPerSession.trim()
  const perDayText = draft.recordsPerIpDay.trim()
  const records = Number(recordsText)
  const perDay = Number(perDayText)
  const routes = draft.routes

  const budget: PerimeterConfigPatch['budget'] = {}
  if (recordsText !== '' && records !== config.budget?.records_per_session) {
    budget.records_per_session = records
  }
  if (perDayText !== '' && perDay !== config.budget?.records_per_ip_day) {
    budget.records_per_ip_day = perDay
  }

  const changed =
    thresholds.some((t, i) => t !== config.thresholds?.[i]) ||
    Object.keys(budget).length > 0 ||
    (['decoy_links', 'maze', 'tarpit'] as const).some((k) => draft.ladder[k] !== config.ladder?.[k]) ||
    JSON.stringify(routes) !==
      JSON.stringify((config.routes ?? []).map((r) => ({ prefix: r.prefix, mode: r.mode })))
  if (!changed) return null
  return {
    thresholds,
    ...(Object.keys(budget).length > 0 ? { budget } : {}),
    ladder: draft.ladder,
    routes,
  }
}

/**
 * The gateway's own policy, collapsed because most people never touch it. A save
 * says whether it reached the server's config file or only this process.
 */
export function PolicyPanel({ appId }: { appId: number }) {
  const [open, setOpen] = useState(false)
  const [config, setConfig] = useState<PerimeterConfig | null>(null)
  const [draft, setDraft] = useState<Draft | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState<string | null>(null)
  const [saved, setSaved] = useState<string | null>(null)
  const [newPrefix, setNewPrefix] = useState('')
  const [newMode, setNewMode] = useState<'browser' | 'api'>('api')

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const next = await api.perimeterConfig(appId)
      setConfig(next)
      setDraft(draftOf(next))
    } catch (e) {
      setConfig(null)
      setDraft(null)
      setError(problemOf(e))
    } finally {
      setLoading(false)
    }
  }, [appId])

  function toggleOpen() {
    const next = !open
    setOpen(next)
    if (next && config === null && !loading) void load()
  }

  const patch = config && draft ? patchOf(config, draft) : null
  const thresholdsValid =
    !draft ||
    draft.thresholds.every((t) => Number.isFinite(Number(t)) && Number(t) > 0 && Number(t) <= 1) &&
      (() => {
        const t = draft.thresholds.map(Number)
        return t[0] < t[1] && t[1] < t[2]
      })()

  function addRoute() {
    if (!draft) return
    const prefix = newPrefix.trim()
    if (!prefix.startsWith('/')) return
    if (draft.routes.some((r) => r.prefix === prefix)) return
    setDraft({ ...draft, routes: [...draft.routes, { prefix, mode: newMode }] })
    setNewPrefix('')
  }

  async function save() {
    if (!config || !draft || !patch || saving) return
    setSaving(true)
    setSaveError(null)
    setSaved(null)
    try {
      const res = await api.perimeterPutConfig(appId, patch)
      // The contract lets PUT answer only {saved}. When it does, re-read the
      // effective config rather than render a draft built from missing fields.
      const next = Array.isArray(res.thresholds) ? res : await api.perimeterConfig(appId)
      setConfig(next)
      setDraft(draftOf(next))
      setSaved(
        res.saved === true
          ? 'Saved to the gateway’s config file.'
          : res.saved === false
            ? 'Applies until the gateway restarts.'
            : 'Saved, but the gateway did not report whether it reached its config file.',
      )
    } catch (e) {
      setSaveError(problemOf(e))
    } finally {
      setSaving(false)
    }
  }

  return (
    <section aria-labelledby="policy-title" className="border border-seam/60">
      <h2 id="policy-title" className="m-0">
        <button
          type="button"
          aria-expanded={open}
          aria-controls="policy-body"
          onClick={toggleOpen}
          className="flex w-full items-center gap-3 px-4 py-3 text-left transition-colors hover:bg-raised/40"
        >
          <ChevronDown
            aria-hidden
            strokeWidth={1.5}
            className={cn('size-4 shrink-0 text-ash transition-transform', open && 'rotate-180')}
          />
          <span className="text-[13px] font-semibold text-ivory">Policy</span>
          <span className="text-[11px] text-ash-dim">
            routes · budgets · ladder · sensitivity
          </span>
        </button>
      </h2>

      <div id="policy-body" hidden={!open}>
        <div className="border-t border-seam/60 px-4 py-4">
          {loading && !config && (
            <p role="status" className="text-[12px] text-ash">
              Reading the gateway's config…
            </p>
          )}
          {error && (
            <p role="alert" className="text-[12px] text-ember">
              {error}{' '}
              <button
                type="button"
                onClick={() => void load()}
                className="min-h-6 text-gold underline decoration-gold/50 underline-offset-2 hover:decoration-gold"
              >
                Try again
              </button>
            </p>
          )}

          {config && draft && (
            <div className="space-y-5">
              <div>
                <h3 className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">Routes</h3>
                <p className="mt-1 text-[11px] leading-snug text-ash">
                  A prefix decides how requests under it are judged. Longest prefix wins; anything
                  unmatched is a browser page.
                </p>
                <ul className="mt-2 divide-y divide-seam/40 border border-seam/50">
                  {draft.routes.map((r) => (
                    <li key={r.prefix} className="flex items-center gap-3 px-3 py-1.5 text-[12px]">
                      <span className="min-w-0 flex-1 break-all font-mono text-ivory">{r.prefix}</span>
                      <span className="text-[10px] uppercase tracking-wide text-ash">{r.mode}</span>
                      <button
                        type="button"
                        aria-label={`Remove route ${r.prefix}`}
                        onClick={() =>
                          setDraft({ ...draft, routes: draft.routes.filter((x) => x.prefix !== r.prefix) })
                        }
                        className="min-h-6 rounded px-1 text-[11px] text-ash transition-colors hover:text-ember"
                      >
                        Remove
                      </button>
                    </li>
                  ))}
                  {draft.routes.length === 0 && (
                    <li className="px-3 py-2 text-[12px] text-ash">
                      No route overrides: every path is judged as a browser page.
                    </li>
                  )}
                </ul>
                <div className="mt-2 flex flex-wrap items-end gap-2">
                  <div className="min-w-[180px] flex-1">
                    <label htmlFor="policy-prefix" className="mb-1 block text-[11px] text-ash">
                      Prefix
                    </label>
                    <input
                      id="policy-prefix"
                      className={inputClass}
                      value={newPrefix}
                      onChange={(e) => setNewPrefix(e.target.value)}
                      placeholder="/api/public/"
                      autoComplete="off"
                      spellCheck={false}
                    />
                  </div>
                  <div className="w-40">
                    <span className="mb-1 block text-[11px] text-ash">Mode</span>
                    <Select
                      value={newMode}
                      onChange={(v) => setNewMode(v)}
                      options={[
                        { value: 'api', label: 'API' },
                        { value: 'browser', label: 'Browser' },
                      ]}
                      aria-label="Route mode"
                      size="sm"
                      minMenuWidth={140}
                    />
                  </div>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    disabled={!newPrefix.trim().startsWith('/')}
                    onClick={addRoute}
                  >
                    Add route
                  </Button>
                </div>
              </div>

              <div>
                <h3 className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">Budgets</h3>
                <div className="mt-2 grid gap-3 sm:grid-cols-2">
                  <div>
                    <label htmlFor="policy-records-session" className="mb-1 block text-[11px] text-ash">
                      Distinct records per session
                    </label>
                    <input
                      id="policy-records-session"
                      type="number"
                      min={0}
                      className={inputClass}
                      value={draft.recordsPerSession}
                      onChange={(e) => setDraft({ ...draft, recordsPerSession: e.target.value })}
                    />
                  </div>
                  <div>
                    <label htmlFor="policy-records-day" className="mb-1 block text-[11px] text-ash">
                      Distinct records per address per day
                    </label>
                    <input
                      id="policy-records-day"
                      type="number"
                      min={0}
                      className={inputClass}
                      value={draft.recordsPerIpDay}
                      onChange={(e) => setDraft({ ...draft, recordsPerIpDay: e.target.value })}
                    />
                  </div>
                </div>
              </div>

              <div>
                <h3 className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">Ladder</h3>
                <div className="mt-2 grid gap-2 sm:grid-cols-3">
                  {LADDER.map(({ key, label, hint }) => {
                    const on = draft.ladder[key]
                    return (
                      <button
                        key={key}
                        type="button"
                        role="switch"
                        aria-checked={on}
                        onClick={() => setDraft({ ...draft, ladder: { ...draft.ladder, [key]: !on } })}
                        className="flex items-center justify-between gap-3 rounded-md border border-seam/60 px-3 py-2 text-left transition-colors hover:border-seam"
                      >
                        <span className="min-w-0">
                          <span className="block text-[12px] text-ivory">{label}</span>
                          <span className="block text-[10px] leading-snug text-ash-dim">{hint}</span>
                        </span>
                        <span
                          aria-hidden
                          className={cn(
                            'relative h-4 w-7 shrink-0 rounded-full transition-colors',
                            on ? 'bg-gold' : 'bg-ash/50 ring-1 ring-ash/40',
                          )}
                        >
                          <span
                            className={cn(
                              'absolute top-0.5 size-3 rounded-full bg-void transition-transform',
                              on ? 'left-3.5' : 'left-0.5',
                            )}
                          />
                        </span>
                      </button>
                    )
                  })}
                </div>
              </div>

              <div>
                <h3 className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">Sensitivity</h3>
                <p className="mt-1 text-[11px] text-ash">
                  The level boundaries the gateway scores against. They must increase.
                </p>
                <div className="mt-2 grid gap-3 sm:grid-cols-3">
                  {(['Suspicious at', 'Agent at', 'Tarpit at'] as const).map((label, i) => (
                    <div key={label}>
                      <label htmlFor={`policy-threshold-${i}`} className="mb-1 block text-[11px] text-ash">
                        {label}
                      </label>
                      <input
                        id={`policy-threshold-${i}`}
                        type="number"
                        step="0.01"
                        min={0}
                        max={1}
                        className={inputClass}
                        value={draft.thresholds[i] ?? ''}
                        onChange={(e) => {
                          const next = [...draft.thresholds]
                          next[i] = e.target.value
                          setDraft({ ...draft, thresholds: next })
                        }}
                      />
                    </div>
                  ))}
                </div>
                {!thresholdsValid && (
                  <p className="mt-1 text-[11px] text-ember">
                    Thresholds must be strictly increasing, each above 0 and at most 1.
                  </p>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-3 border-t border-seam/60 pt-3">
                <Button
                  type="button"
                  variant="primary"
                  size="sm"
                  loading={saving}
                  disabled={!patch || !thresholdsValid || saving}
                  onClick={() => void save()}
                >
                  Save policy
                </Button>
                <span className="text-[11px] text-ash-dim">{patch ? 'Unsaved changes' : 'No changes'}</span>
                {saved && !patch && (
                  <span role="status" className="text-[12px] text-verdigris">
                    {saved}
                  </span>
                )}
                {saveError && (
                  <span role="alert" className="text-[12px] text-ember">
                    {saveError}
                  </span>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  )
}
