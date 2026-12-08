import { useCallback, useEffect, useId, useMemo, useRef, useState, type RefObject } from 'react'
import { ChevronDown } from 'lucide-react'
import {
  api,
  CoreError,
  type AgentsResponse,
  type FortifyApplyResult,
  type FortifyPlan,
  type FortifyProfile,
  type FortifySettings,
  type MazeProblem,
  type ProtectionItem,
  type ProtectionStatus,
  type TrapPublish,
} from '../../lib/api'
import { cn } from '../../lib/utils'
import { AgentPicker } from '../dragnet/AgentPicker'
import type { AgentChoice } from '../dragnet/NextStep'
import { Badge } from '../ui/badge'
import { Button } from '../ui/button'
import { ProtectionPreviewDialog } from './ProtectionPreviewDialog'

const inputClass =
  'h-9 w-full rounded-md border border-ash/40 bg-void px-3 text-[13px] text-ivory placeholder:text-ash disabled:opacity-60'
const labelClass = 'mb-1.5 block text-[12px] font-medium text-ash'

/** Every status the core can answer, in the words the user sees. Never colour alone. */
const CHIP: Record<ProtectionStatus, { label: string; tone: 'gold' | 'ash' }> = {
  missing: { label: 'Missing', tone: 'ash' },
  applied: { label: 'Applied', tone: 'gold' },
  partial: { label: 'Partly done', tone: 'gold' },
  present: { label: 'Yours', tone: 'ash' },
  not_applicable: { label: 'Not for this app', tone: 'ash' },
  agent_only: { label: 'Agent can do it', tone: 'ash' },
}

const FRAMEWORK: Record<FortifyProfile['framework'], string> = {
  vite: 'Vite',
  next: 'Next.js',
  cra: 'Create React App',
  astro: 'Astro',
  sveltekit: 'SvelteKit',
  static: 'Static site',
  go: 'Go',
  node: 'Node',
  unknown: 'Unknown stack',
}

const DESKTOP: Record<string, string> = { electron: 'Electron', tauri: 'Tauri', wails: 'Wails' }
const DEPLOY: Record<string, string> = { vercel: 'Vercel', netlify: 'Netlify', fly: 'Fly.io', docker: 'Docker' }

/** The one-line stack summary, e.g. "Vite · web root web/public · Go server api/main.go". */
function profileLine(p: FortifyProfile): string[] {
  const parts: string[] = []
  const desktop = DESKTOP[p.desktop]
  parts.push(desktop ? `${FRAMEWORK[p.framework]} in ${desktop}` : FRAMEWORK[p.framework])
  if (p.webRoot === '.') parts.push('web root the repo root')
  else if (p.webRoot) parts.push(`web root ${p.webRoot}`)
  else parts.push('no public web root found')
  if (p.server === 'go-mux') parts.push(`Go server ${p.serverFile || 'in this folder'}`)
  else if (p.server === 'express') parts.push(`Express server ${p.serverFile || 'in this folder'}`)
  const deploy = DEPLOY[p.deploy]
  if (deploy) parts.push(`deploys to ${deploy}`)
  return parts
}

/** The core's own words when it has them; a plain sentence otherwise. */
function problemOf(e: unknown): string {
  if (e instanceof CoreError) {
    if (e.status === 404 || e.status === 501)
      return 'This core build has no Fortify routes yet. Restart Sentinel to enable protections.'
    const said = e.message.trim()
    return said || `The core answered ${e.status}.`
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return said || 'The core did not answer.'
}

/** A 404 on the plan route means this core predates Fortify: the panel renders nothing. */
function isMissingRoute(e: unknown): boolean {
  const status = (e as { status?: number } | null)?.status
  return status === 404 || status === 501
}

/** The linter's verdict from a 422, in the words Maze uses. */
function problemsOf(e: unknown): MazeProblem[] {
  const body = e instanceof CoreError ? (e.body as { problems?: unknown } | undefined) : undefined
  if (!Array.isArray(body?.problems)) return []
  return body.problems.map((raw) => {
    const p = (raw ?? {}) as Partial<MazeProblem>
    return {
      field: typeof p.field === 'string' ? p.field : '',
      rule: typeof p.rule === 'string' ? p.rule : '',
      detail: typeof p.detail === 'string' ? p.detail : '',
      severity: p.severity === 'warn' ? 'warn' : 'block',
    } satisfies MazeProblem
  })
}

/** Sentinel can write it itself, and there is something left to write. */
function canApply(item: ProtectionItem): boolean {
  return item.autofix && (item.status === 'missing' || item.status === 'partial')
}


/**
 * Fortify's app-specific protections: what Sentinel would add to this app to
 * make copying cost more and to leave a mark on a copy. Not findings: nothing
 * here is scored or counted in Exposure. Everything is read on open; a patch
 * is written only after the user asks for it.
 */
export function ProtectionsPanel({
  appId,
  hasFolder,
  enabled,
  choice,
  agents,
  onChoice,
  onToast,
}: {
  appId: number
  /** False for a URL-only app: its protections are presence checks, not patches. */
  hasFolder: boolean
  /** False while the core is offline: nothing is read. */
  enabled: boolean
  agents: AgentsResponse | null
  choice: AgentChoice | null
  onChoice: (c: AgentChoice) => void
  onToast: (text: string, tone?: 'ok' | 'error') => void
}) {
  const headingId = useId()
  const [plan, setPlan] = useState<FortifyPlan | null>(null)
  const [loading, setLoading] = useState(false)
  const [loadProblem, setLoadProblem] = useState<string | null>(null)
  const [missing, setMissing] = useState(false)
  /** One line saying what the last action did; cleared on the next one. */
  const [result, setResult] = useState<string | null>(null)
  const [actionProblem, setActionProblem] = useState<string | null>(null)

  const [selected, setSelected] = useState<string[]>([])
  const [branch, setBranch] = useState(true)
  const [applying, setApplying] = useState(false)

  /** The item whose patch dialog is open, and whether it shows: the item stays put while it fades out. */
  const [previewFor, setPreviewFor] = useState<ProtectionItem | null>(null)
  const [previewOpen, setPreviewOpen] = useState(false)
  const returnFocus = useRef<HTMLElement | null>(null)

  const [publishing, setPublishing] = useState(false)
  const [publishProblems, setPublishProblems] = useState<MazeProblem[]>([])
  const [publishPath, setPublishPath] = useState<string | null>(null)

  const [settingsOpen, setSettingsOpen] = useState(false)
  const [form, setForm] = useState({ canonicalUrl: '', contact: '', license: '' })
  const [saving, setSaving] = useState(false)
  const seeded = useRef(false)

  const [pickerOpen, setPickerOpen] = useState(false)
  const pickerWrap = useRef<HTMLDivElement>(null)
  const pickerChevron = useRef<HTMLButtonElement>(null)
  const launching = useRef(false)

  const seq = useRef(0)

  const load = useCallback(async () => {
    const mine = ++seq.current
    setLoading(true)
    setLoadProblem(null)
    try {
      const next = await api.fortifyPlan(appId)
      if (seq.current !== mine) return
      setMissing(false)
      setPlan(next)
      if (next?.settings && !seeded.current) {
        seeded.current = true
        setForm({
          canonicalUrl: next.settings.canonicalUrl ?? '',
          contact: next.settings.contact ?? '',
          license: next.settings.license ?? '',
        })
      }
    } catch (e) {
      if (seq.current !== mine) return
      if (isMissingRoute(e)) {
        setMissing(true)
        setPlan(null)
        return
      }
      setLoadProblem(problemOf(e))
    } finally {
      if (seq.current === mine) setLoading(false)
    }
  }, [appId])

  useEffect(() => {
    if (!enabled) return
    void load()
    return () => {
      seq.current++
    }
  }, [enabled, load])

  // An outside press closes the agent picker, as the split button in NextStep does.
  useEffect(() => {
    if (!pickerOpen) return
    function outside(e: MouseEvent) {
      if (!pickerWrap.current?.contains(e.target as Node)) setPickerOpen(false)
    }
    document.addEventListener('mousedown', outside)
    return () => document.removeEventListener('mousedown', outside)
  }, [pickerOpen])

  const items = plan?.items ?? []
  const trap = plan?.trap ?? null
  // A core still landing the field answers a shorter plan; the panel stays readable.
  const profile = plan?.profile
  const settings: FortifySettings = plan?.settings ?? {
    canonicalUrl: '',
    contact: '',
    license: '',
    trapPrefix: '',
  }
  const selectedSet = new Set(selected)
  const pickedItems = items.filter((i) => selectedSet.has(i.id))
  const applicable = pickedItems.filter(canApply)
  // The agent can also implement what Sentinel has no generator for (agent_only).
  const handoff = pickedItems.filter(
    (i) => i.status === 'missing' || i.status === 'partial' || i.status === 'agent_only',
  )

  function toggle(id: string, on: boolean) {
    setSelected((list) => (on ? [...list.filter((x) => x !== id), id] : list.filter((x) => x !== id)))
  }

  /** Applies one item (from a preview) or the selection, then re-reads the plan. */
  async function apply(ids: string[], hash?: string) {
    if (ids.length === 0 || applying) return
    setApplying(true)
    setActionProblem(null)
    setResult(null)
    let res: FortifyApplyResult
    try {
      res = await api.fortifyApply(appId, ids, { branch, hash })
    } catch (e) {
      setActionProblem(problemOf(e))
      return
    } finally {
      setApplying(false)
    }
    await afterWrite(res)
  }

  /** Shared tail of every write: say what happened in one line, then reload the plan. */
  async function afterWrite(res: FortifyApplyResult) {
    // The core answers with the fresh plan; the reload below is the second half of the contract.
    if (res.plan) setPlan(res.plan)
    const applied = res.applied ?? []
    const n = applied.length
    const word = n === 1 ? 'protection' : 'protections'
    const wrote =
      n === 0
        ? 'Nothing was written.'
        : res.branch
          ? `Applied ${n} ${word} on ${res.branch}. Review: git diff ${res.from ?? 'HEAD'}..${res.branch}`
          : `Applied ${n} ${word} in place.`
    const skipped = res.skipped ?? []
    const k = skipped.length
    setResult(
      k === 0
        ? wrote
        : `${n === 0 ? '' : `${wrote} `}${k} ${k === 1 ? 'protection was' : 'protections were'} skipped: ${skipped[0].reason}`,
    )
    setSelected([])
    await load()
  }

  async function publish() {
    if (publishing) return
    setPublishing(true)
    setPublishProblems([])
    setActionProblem(null)
    setResult(null)
    let res: TrapPublish
    try {
      res = await api.fortifyPublishTrap(appId)
    } catch (e) {
      // A 422 carries the linter's own reasons; they are what the user has to act on.
      const problems = problemsOf(e)
      setPublishProblems(problems)
      if (problems.length === 0) setActionProblem(problemOf(e))
      return
    } finally {
      setPublishing(false)
    }
    setPublishPath(res.path ?? null)
    const n = res.decoys?.length ?? 0
    setResult(`Published ${n} ${n === 1 ? 'decoy' : 'decoys'} at ${res.path || 'the app folder'}.`)
    setPublishProblems(res.problems ?? [])
    await load()
  }

  async function saveSettings() {
    if (saving) return
    setSaving(true)
    setActionProblem(null)
    setResult(null)
    let next: FortifyPlan
    try {
      next = await api.fortifySaveSettings(appId, {
        canonicalUrl: form.canonicalUrl.trim(),
        contact: form.contact.trim(),
        license: form.license.trim(),
      })
    } catch (e) {
      setActionProblem(problemOf(e))
      return
    } finally {
      setSaving(false)
    }
    setPlan(next)
    const s: FortifySettings | undefined = next?.settings
    if (s) setForm({ canonicalUrl: s.canonicalUrl ?? '', contact: s.contact ?? '', license: s.license ?? '' })
    setResult('Settings saved. Rebuild the honest files to use them.')
    await load()
  }

  async function launchAgent(c: AgentChoice) {
    const ids = handoff.map((i) => i.id)
    if (ids.length === 0 || launching.current) return
    launching.current = true
    setActionProblem(null)
    setResult(null)
    try {
      const res = await api.agentLaunchProtections(appId, ids, c.agent, c.model)
      if (!res.launched) {
        setActionProblem('No terminal opened. Install a terminal the app can use, then try again.')
        return
      }
      onChoice(c)
      onToast(`Opened a terminal in ${res.dir || 'the app folder'}`)
      setResult(`Handed ${ids.length} ${ids.length === 1 ? 'protection' : 'protections'} to your agent.`)
    } catch (e) {
      setActionProblem(problemOf(e))
    } finally {
      launching.current = false
    }
  }

  function openPreview(item: ProtectionItem) {
    returnFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
    setPreviewFor(item)
    setPreviewOpen(true)
  }

  const profileParts = useMemo(() => (profile ? profileLine(profile) : []), [profile])

  if (!enabled || missing) return null

  return (
    <section
      aria-labelledby={headingId}
      className="rounded-[10px] border border-seam bg-basalt px-5 py-4"
    >
      <h2 id={headingId} className="text-[14px] font-semibold tracking-wide text-ivory">
        Protections
      </h2>
      <p className="mt-1 text-[13px] leading-[1.55] text-ash">
        Not scored. They make copying cost more and let you trace a copy back.
      </p>

      {loading && (
        <p role="status" className="mt-3 text-[13px] text-ash">
          Reading the plan…
        </p>
      )}

      {loadProblem !== null && (
        <div role="alert" className="mt-3 rounded-md border border-ember/40 bg-void px-4 py-3">
          <p className="text-sm text-ember">{loadProblem}</p>
          <button
            type="button"
            onClick={() => void load()}
            className="mt-2 text-[12px] text-gold underline decoration-gold/50 underline-offset-2 hover:decoration-gold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
          >
            Try again
          </button>
        </div>
      )}

      {plan && (
        <>
          {profileParts.length > 0 && <p className="mt-3 text-[12px] text-ash">{profileParts.join(' · ')}</p>}
          {(profile?.notes ?? []).length > 0 && (
            <ul aria-label="What the scan found about this stack" className="mt-1 space-y-0.5 text-[11px] text-ash-dim">
              {(profile?.notes ?? []).map((n) => (
                <li key={n}>{n}</li>
              ))}
            </ul>
          )}

          <ul aria-label="Protections" className="mt-4 divide-y divide-seam/60">
            {items.map((item) => {
              const chip = CHIP[item.status] ?? { label: item.status || 'Unknown', tone: 'ash' as const }
              const selectable = hasFolder && (canApply(item) || item.status === 'agent_only')
              const boxId = `protect-${appId}-${item.id}`
              return (
                <li key={item.id} className="flex gap-3 py-4 first:pt-0 last:pb-0">
                  {hasFolder && (
                    <input
                      type="checkbox"
                      id={boxId}
                      className="mt-1 size-4 shrink-0 accent-gold disabled:opacity-40"
                      checked={selectedSet.has(item.id)}
                      disabled={!selectable || applying}
                      onChange={(e) => toggle(item.id, e.target.checked)}
                    />
                  )}
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      {hasFolder ? (
                        <label htmlFor={boxId} className="text-[13px] text-ivory">
                          {item.title}
                        </label>
                      ) : (
                        <span className="text-[13px] text-ivory">{item.title}</span>
                      )}
                      <Badge tone={chip.tone} className="px-1.5 py-0.5 text-[10px]">
                        {chip.label}
                      </Badge>
                    </div>
                    <p className="mt-1 text-[12px] leading-[1.55] text-ash">{item.why}</p>
                    {item.detail !== '' && (
                      <p className="mt-1 text-[12px] leading-[1.55] text-ivory/80">{item.detail}</p>
                    )}
                    {(item.files ?? []).length > 0 && (
                      <p className="mt-1 break-all font-mono text-[11px] text-ash-dim">
                        {(item.files ?? []).join(' · ')}
                      </p>
                    )}
                    {hasFolder && canApply(item) && (
                      <div className="mt-2">
                        <Button type="button" variant="ghost" size="sm" onClick={() => openPreview(item)}>
                          Preview
                          <span className="sr-only"> {item.title}</span>
                        </Button>
                      </div>
                    )}

                    {item.id === 'M-trap' && trap && hasFolder && (
                      <TrapBlock
                        trap={trap}
                        item={item}
                        hasFolder={hasFolder}
                        publishing={publishing}
                        problems={publishProblems}
                        path={publishPath}
                        onPublish={() => void publish()}
                      />
                    )}
                  </div>
                </li>
              )
            })}
          </ul>

          {!hasFolder && (
            <p className="mt-3 text-[12px] text-ash">
              Add the source folder to this app to apply anything here. A live address only shows what is there now.
            </p>
          )}

          {hasFolder && (
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-seam/60 pt-4">
              <div className="flex flex-col gap-1.5">
                <label className="flex items-center gap-2 text-[12px] text-ash">
                  <input
                    type="checkbox"
                    className="size-4 accent-gold"
                    checked={branch}
                    disabled={applying}
                    onChange={(e) => setBranch(e.target.checked)}
                  />
                  Commit on a branch of its own
                </label>
                <p className="max-w-[52ch] text-[11px] leading-snug text-ash-dim">
                  {branch ? (
                    <>
                      Saved on a new branch (<span className="font-mono">sentinel/fortify-…</span>). Your current branch
                      is not touched. To undo, delete that branch.
                    </>
                  ) : (
                    'The files are edited in place. Commit or back up first.'
                  )}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  disabled={applicable.length === 0 || applying}
                  onClick={() => void apply(applicable.map((i) => i.id))}
                >
                  {applying
                    ? 'Applying…'
                    : `Apply selected${applicable.length > 0 ? ` (${applicable.length})` : ''}`}
                </Button>
                <AgentHandoff
                  agents={agents}
                  choice={choice}
                  open={pickerOpen}
                  wrapRef={pickerWrap}
                  chevronRef={pickerChevron}
                  disabled={handoff.length === 0}
                  onToggle={() => setPickerOpen((o) => !o)}
                  onLaunch={(c) => {
                    setPickerOpen(false)
                    void launchAgent(c)
                  }}
                  onSave={(c) => {
                    setPickerOpen(false)
                    onChoice(c)
                    window.requestAnimationFrame(() => pickerChevron.current?.focus())
                  }}
                  onEscape={() => {
                    setPickerOpen(false)
                    window.requestAnimationFrame(() => pickerChevron.current?.focus())
                  }}
                />
              </div>
            </div>
          )}

          {hasFolder && (
            <SettingsForm
              open={settingsOpen}
              settings={settings}
              form={form}
              saving={saving}
              onToggle={() => setSettingsOpen((o) => !o)}
              onChange={(patch) => setForm((f) => ({ ...f, ...patch }))}
              onSave={() => void saveSettings()}
            />
          )}

          {result !== null && (
            <p role="status" className="mt-3 break-words rounded-md border border-verdigris/40 bg-void px-4 py-3 text-[13px] text-verdigris">
              {result}
            </p>
          )}

          {actionProblem !== null && (
            <p role="alert" className="mt-3 break-words rounded-md border border-ember/40 bg-void px-4 py-3 text-[13px] text-ember">
              {actionProblem}
            </p>
          )}
        </>
      )}

      <ProtectionPreviewDialog
        // Remount per item, so a previous patch never flashes in the next one.
        key={`preview-${appId}-${previewFor?.id ?? 'none'}`}
        open={previewOpen}
        onOpenChange={(o) => {
          setPreviewOpen(o)
          if (!o) window.requestAnimationFrame(() => returnFocus.current?.focus())
        }}
        appId={appId}
        item={previewFor}
        branch={branch}
        trapPrefix={trap?.prefix ?? ''}
        trapPublished={trap?.published ?? false}
        onApplied={(res) => void afterWrite(res)}
      />
    </section>
  )
}

/** The trap's own block: the prefix, what is published, and the publish action. */
function TrapBlock({
  trap,
  item,
  hasFolder,
  publishing,
  problems,
  path,
  onPublish,
}: {
  trap: NonNullable<FortifyPlan['trap']>
  item: ProtectionItem
  hasFolder: boolean
  publishing: boolean
  problems: MazeProblem[]
  path: string | null
  onPublish: () => void
}) {
  const blocks = problems.filter((p) => p.severity === 'block')
  const canPublish = hasFolder && item.status !== 'not_applicable' && item.status !== 'agent_only'
  return (
    <div className="mt-3 rounded-md border border-seam bg-void px-3 py-3">
      <p className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">Trap content</p>
      <dl className="mt-2 grid gap-x-4 gap-y-1 text-[12px] sm:grid-cols-2">
        <div className="flex gap-1.5">
          <dt className="text-ash">Prefix</dt>
          <dd className="break-all font-mono text-ivory">{trap.prefix || 'none yet'}</dd>
        </div>
        <div className="flex gap-1.5">
          <dt className="text-ash">Content</dt>
          <dd className="text-ivory">{trap.published ? `Published, ${trap.decoys} decoys` : 'Not published'}</dd>
        </div>
        <div className="flex gap-1.5">
          <dt className="text-ash">Rotation</dt>
          <dd className="text-ivory">{trap.rotation || 'none yet'}</dd>
        </div>
        <div className="flex gap-1.5">
          <dt className="text-ash">Git</dt>
          <dd className="text-ivory">
            {trap.ignored ? '.sentinel/ is ignored' : 'not a git repo, so nothing is ignored'}
          </dd>
        </div>
      </dl>
      {path !== null && <p className="mt-2 break-all font-mono text-[11px] text-ash">wrote {path}</p>}
      <p className="mt-2 text-[12px] leading-[1.55] text-ash">
        Ship <span className="font-mono text-ivory">.sentinel/trap.json</span> with your server (it is git-ignored) or
        set <span className="font-mono text-ivory">SENTINEL_TRAP_FILE</span>.
      </p>

      {problems.length > 0 && (
        <>
          <p className={blocks.length > 0 ? 'mt-2 text-[12px] text-ember' : 'mt-2 text-[12px] text-ash'}>
            {blocks.length > 0
              ? `The linter blocked the content with ${blocks.length} ${blocks.length === 1 ? 'problem' : 'problems'}. Fix them in your app, then publish again.`
              : 'The linter had notes; the content can still be published.'}
          </p>
          <ul aria-label="Trap content problems" className="mt-1 space-y-1">
            {problems.map((p, i) => (
              <li
                key={`${p.rule}-${i}`}
                className={p.severity === 'block' ? 'text-[12px] text-ember' : 'text-[12px] text-ash'}
              >
                {p.field ? `${p.field}: ` : ''}
                {p.detail || p.rule}
              </li>
            ))}
          </ul>
        </>
      )}

      {canPublish && (
        <div className="mt-3">
          <Button type="button" variant="secondary" size="sm" loading={publishing} onClick={onPublish}>
            Publish trap content
          </Button>
          <p className="mt-1.5 text-[11px] text-ash-dim">
            Only you can do this: Sentinel lints and signs the content it writes into your app.
          </p>
        </div>
      )}
    </div>
  )
}

/** Hand-to-agent as a button with a chevron: the remembered choice, or the picker. */
function AgentHandoff({
  agents,
  choice,
  open,
  wrapRef,
  chevronRef,
  disabled,
  onToggle,
  onLaunch,
  onSave,
  onEscape,
}: {
  agents: AgentsResponse | null
  choice: AgentChoice | null
  open: boolean
  wrapRef: RefObject<HTMLDivElement | null>
  chevronRef: RefObject<HTMLButtonElement | null>
  disabled: boolean
  onToggle: () => void
  onLaunch: (c: AgentChoice) => void
  onSave: (c: AgentChoice) => void
  onEscape: () => void
}) {
  if (!agents) {
    return (
      <Button type="button" variant="secondary" disabled>
        Agent launcher not available: restart Sentinel
      </Button>
    )
  }

  const noTerminal = !agents.terminal.found
  const agentName = choice ? (agents.agents.find((a) => a.id === choice.agent)?.name ?? choice.agent) : ''
  const chosenText = choice ? (choice.model ? `${agentName} · ${choice.model}` : agentName) : 'choose agent'

  return (
    <div className="flex flex-col items-end gap-1">
      <div ref={wrapRef} className="relative inline-flex">
        <Button
          type="button"
          variant="secondary"
          disabled={disabled || noTerminal}
          onClick={() => (choice ? onLaunch(choice) : onToggle())}
        >
          Hand to agent
          <span className="font-mono text-[11px] font-normal opacity-70">{chosenText}</span>
        </Button>
        <Button
          ref={chevronRef}
          type="button"
          variant="secondary"
          className="w-9 border-l-0 px-0"
          aria-label="Change the agent and model for protections"
          aria-haspopup="dialog"
          aria-expanded={open}
          disabled={noTerminal}
          onClick={onToggle}
        >
          <ChevronDown className="size-4" strokeWidth={1.5} aria-hidden />
        </Button>
        {open && (
          <div className="absolute right-0 top-full z-40 mt-2">
            <AgentPicker
              agents={agents}
              choice={choice}
              canLaunch={!noTerminal}
              onUse={onLaunch}
              onSave={onSave}
              onEscape={onEscape}
            />
          </div>
        )}
      </div>
      {noTerminal && (
        <p className="text-[11px] text-ash">No terminal found. Set SENTINEL_TERMINAL, then try again.</p>
      )}
    </div>
  )
}

/** The honest files' knobs, collapsed by default: most people never touch them. */
function SettingsForm({
  open,
  settings,
  form,
  saving,
  onToggle,
  onChange,
  onSave,
}: {
  open: boolean
  settings: FortifySettings
  form: { canonicalUrl: string; contact: string; license: string }
  saving: boolean
  onToggle: () => void
  onChange: (patch: Partial<{ canonicalUrl: string; contact: string; license: string }>) => void
  onSave: () => void
}) {
  const id = useId()
  return (
    <div className="mt-4 border-t border-seam/60 pt-3">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={`${id}-panel`}
        onClick={onToggle}
        className="flex items-center gap-2 text-[12px] text-ash transition-colors hover:text-ivory focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
      >
        Settings
        <ChevronDown
          aria-hidden
          strokeWidth={1.5}
          className={cn('size-4 transition-transform', open && 'rotate-180')}
        />
      </button>
      {open && (
        <div id={`${id}-panel`} className="mt-3 grid gap-3 sm:grid-cols-3">
          <div>
            <label htmlFor={`${id}-url`} className={labelClass}>
              Canonical URL <span className="text-ash-dim">(optional)</span>
            </label>
            <input
              id={`${id}-url`}
              className={inputClass}
              value={form.canonicalUrl}
              onChange={(e) => onChange({ canonicalUrl: e.target.value })}
              placeholder={settings.canonicalUrl || 'https://your.app'}
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <div>
            <label htmlFor={`${id}-contact`} className={labelClass}>
              Contact <span className="text-ash-dim">(optional)</span>
            </label>
            <input
              id={`${id}-contact`}
              className={inputClass}
              value={form.contact}
              onChange={(e) => onChange({ contact: e.target.value })}
              placeholder={settings.contact || 'you@your.app'}
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <div>
            <label htmlFor={`${id}-license`} className={labelClass}>
              License <span className="text-ash-dim">(optional)</span>
            </label>
            <input
              id={`${id}-license`}
              className={inputClass}
              value={form.license}
              onChange={(e) => onChange({ license: e.target.value })}
              placeholder={settings.license || 'All rights reserved'}
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <div className="sm:col-span-3">
            <Button type="button" variant="secondary" size="sm" loading={saving} onClick={onSave}>
              Save settings
            </Button>
            <p className="mt-1.5 text-[11px] text-ash-dim">
              Used in the honest files: your address, how to reach you, and the terms you offer.
            </p>
          </div>
        </div>
      )}
    </div>
  )
}
