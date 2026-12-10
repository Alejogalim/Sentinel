import { useEffect, useState } from 'react'
import {
  api,
  type AgentInfo,
  type AgentLaunchResult,
  type AgentsResponse,
  type Finding,
} from '../lib/api'
import { copyText } from '../lib/clipboard'
import { categoryLabel, shortLocation } from '../lib/findings'
import { cn } from '../lib/utils'
import { Button } from './ui/button'
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogTitle } from './ui/dialog'
import { Select } from './ui/select'

const STORAGE_KEY = 'sentinel.agentChoice'
/** Same rule the core applies: a model name the core would reject is caught here first. */
const MODEL_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,99}$/

const inputClass =
  'h-9 w-full rounded-md border border-ash/40 bg-void px-3 text-[13px] text-ivory placeholder:text-ash disabled:opacity-60'
const labelClass = 'mb-1.5 block text-[12px] font-medium text-ash'

type Remembered = { agent: string; model: string }

/** The last agent and model the user chose. A broken or missing value means no memory. */
function remembered(): Remembered | null {
  try {
    const v = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? 'null') as Partial<Remembered> | null
    if (typeof v?.agent === 'string' && typeof v?.model === 'string')
      return { agent: v.agent, model: v.model }
  } catch {
    /* unreadable value: start from the default */
  }
  return null
}

function remember(value: Remembered) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(value))
  } catch {
    /* storage unavailable: the choice is simply not kept */
  }
}

/** Restore the saved agent if it is installed, else the first installed one. */
function choose(list: AgentsResponse, saved: Remembered | null): Remembered {
  if (saved && list.agents.some((a) => a.id === saved.agent && a.installed)) return saved
  return { agent: list.agents.find((a) => a.installed)?.id ?? list.agents[0]?.id ?? '', model: '' }
}

/** The core's own words when it gave some; a plain sentence otherwise, never raw JSON. */
function problemOf(e: unknown): string {
  const err = e as { status?: number; message?: string } | null
  const message = err?.message?.trim()
  // A bare "not found" means the route itself is missing (an older core still running);
  // the launch route's own 404 names the finding.
  if (err?.status === 404 && (!message || /^(404 )?(page )?not found$/i.test(message))) {
    return 'This core build has no agent launcher yet. Restart Sentinel (make stop, then make dev).'
  }
  if (message) return message
  return 'The core did not answer.'
}

function Problem({ error }: { error: unknown }) {
  return <p role="alert" className="text-[13px] text-ember">{problemOf(error)}</p>
}

/**
 * Starts a coding agent on one Dragnet finding, in the app's source folder.
 * Opening the dialog changes nothing; Launch opens a terminal, Copy report only
 * copies the report text. Focus is restored by the screen that opens it, as for FixDialog.
 */
export function AgentFixDialog({
  open,
  onClosed,
onOpenChange,
  appId,
  root,
  finding,
  onRescan,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Runs after the exit animation, so the caller can drop the finding and move focus. */
  onClosed?: () => void
  appId: number
  /** The app's source folder, where the agent starts. */
  root: string
  finding: Finding | null
  /** Runs Dragnet's scan again. Omitted where the screen has no scan to run. */
  onRescan?: () => void
}) {
  const [info, setInfo] = useState<AgentsResponse | null>(null)
  const [infoError, setInfoError] = useState<unknown>(null)
  const [agent, setAgent] = useState('')
  const [model, setModel] = useState('')
  const [busy, setBusy] = useState<'launch' | 'copy' | null>(null)
  const [launchError, setLaunchError] = useState<unknown>(null)
  const [launched, setLaunched] = useState<AgentLaunchResult | null>(null)
  const [copied, setCopied] = useState(false)
  const [copyError, setCopyError] = useState<unknown>(null)

  useEffect(() => {
    if (!open) return
    let alive = true
    setInfo(null)
    setInfoError(null)
    setLaunched(null)
    setLaunchError(null)
    setCopied(false)
    setCopyError(null)
    api
      .agents()
      .then((res) => {
        if (!alive) return
        const pick = choose(res, remembered())
        setInfo(res)
        setAgent(pick.agent)
        setModel(pick.model)
      })
      .catch((e) => {
        if (alive) setInfoError(e)
      })
    return () => {
      alive = false
    }
  }, [open])

  const picked: AgentInfo | undefined = info?.agents.find((a) => a.id === agent)
  const modelText = model.trim()
  const modelOk = modelText === '' || MODEL_PATTERN.test(modelText)
  /** The launcher's id for this finding: "D-" plus its fingerprint, not the display id. */
  const itemID = finding?.fp ? `D-${finding.fp}` : null
  const canLaunch = Boolean(
    finding &&
      itemID &&
      info?.terminal.found &&
      picked?.installed &&
      modelOk &&
      !launched &&
      busy === null,
  )
  const canCopy = Boolean(finding && itemID && picked && modelOk && busy === null)

  function changeOpen(next: boolean) {
    // A launch or copy in flight must finish before the dialog goes away.
    if (!next && busy) return
    onOpenChange(next)
  }

  function pickAgent(id: string) {
    setAgent(id)
    setModel('')
    remember({ agent: id, model: '' })
  }

  function changeModel(value: string) {
    setModel(value)
    if (value.trim() === '' || MODEL_PATTERN.test(value.trim()))
      remember({ agent, model: value.trim() })
  }

  async function launch() {
    if (!finding || !itemID || !picked || !canLaunch) return
    setBusy('launch')
    setLaunchError(null)
    try {
      const res = await api.agentLaunch(appId, {
        items: [itemID],
        agent: picked.id,
        model: modelText || undefined,
      })
      if (!res.launched) throw new Error('The core answered but did not open a terminal.')
      setLaunched(res)
    } catch (e) {
      setLaunchError(e)
    } finally {
      setBusy(null)
    }
  }

  async function copyReport() {
    if (!finding || !itemID || !picked || !canCopy) return
    setBusy('copy')
    setCopyError(null)
    setCopied(false)
    try {
      const res = await api.agentLaunch(appId, {
        items: [itemID],
        agent: picked.id,
        model: modelText || undefined,
        dryRun: true,
      })
      if (!res.prompt) throw new Error('The core answered without a report to copy.')
      if (!(await copyText(res.prompt)))
        throw new Error('The clipboard is not available here. Select the report and copy it yourself.')
      setCopied(true)
    } catch (e) {
      setCopyError(e)
    } finally {
      setBusy(null)
    }
  }

  const title = finding ? categoryLabel[finding.category] : 'Fix with agent'
  const agentName = picked?.name ?? 'the agent'

  return (
    <Dialog open={open} onOpenChange={changeOpen} onExitComplete={onClosed}>
      <DialogContent aria-describedby="agent-fix-desc">
        <DialogTitle>{title}</DialogTitle>
        <DialogDescription id="agent-fix-desc">
          Opens a terminal in <span className="font-mono text-ivory">{root}</span> and starts{' '}
          {agentName} with a report of this finding and Sentinel&apos;s MCP tools so it can verify
          the fix. You approve every edit in the agent.
        </DialogDescription>

        {finding && (
          <p className="mt-4 flex flex-wrap items-center gap-x-2 text-[12px] text-ash">
            <span className="uppercase tracking-widest">{finding.severity}</span>
            <span aria-hidden>·</span>
            <span className="font-mono text-ivory">{shortLocation(finding)}</span>
          </p>
        )}
        {finding && !itemID && (
          <p role="note" className="mt-3 text-[13px] leading-relaxed text-gold">
            This report has no stable id yet. Scan again, then hand this finding over.
          </p>
        )}

        {infoError ? (
          <div className="mt-4">
            <Problem error={infoError} />
          </div>
        ) : !info ? (
          <p role="status" className="mt-4 text-sm text-ash">
            Checking which agents are installed…
          </p>
        ) : null}

        <form
          className="mt-4 space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            void launch()
          }}
        >
          <div>
            <label htmlFor="agent-fix-agent" className={labelClass}>
              Agent
            </label>
            <Select
              id="agent-fix-agent"
              aria-label="Agent"
              value={agent}
              onChange={pickAgent}
              disabled={!info || busy !== null || launched !== null}
              options={(info?.agents ?? []).map((a) => ({
                value: a.id,
                label: a.installed ? a.name : `${a.name} (not installed)`,
                disabled: !a.installed,
              }))}
            />
          </div>

          <div>
            <label htmlFor="agent-fix-model" className={labelClass}>
              Model <span className="text-ash-dim">(optional)</span>
            </label>
            <input
              id="agent-fix-model"
              list="agent-fix-models"
              value={model}
              onChange={(e) => changeModel(e.target.value)}
              placeholder="Agent default"
              autoComplete="off"
              spellCheck={false}
              disabled={!picked || busy !== null || launched !== null}
              aria-invalid={!modelOk || undefined}
              aria-describedby="agent-fix-model-hint"
              className={inputClass}
            />
            <datalist id="agent-fix-models">
              {picked?.models.map((m) => (
                <option key={m} value={m} />
              ))}
            </datalist>
            <p
              id="agent-fix-model-hint"
              className={cn('mt-1.5 text-[11px]', modelOk ? 'text-ash' : 'text-ember')}
            >
              {modelOk
                ? 'Leave empty for the agent’s default model. Any model name works.'
                : 'Use letters, digits and . _ : / @ - only, up to 100 characters.'}
            </p>
          </div>

          <div>
            <label htmlFor="agent-fix-folder" className={labelClass}>
              App folder
            </label>
            <input
              id="agent-fix-folder"
              value={root}
              readOnly
              className={cn(inputClass, 'font-mono text-[12px]')}
            />
          </div>

          {info && !info.terminal.found && (
            <p className="text-[13px] text-ash">
              No terminal was found on this machine, so Launch is unavailable. Copy report still
              works: paste it into any agent.
            </p>
          )}
          {picked && !picked.installed && (
            <p className="text-[13px] text-ash">
              {picked.name} is not on your PATH, so it cannot be launched. Install it or pick
              another agent.
            </p>
          )}

          {launched && (
            <div role="status" className="rounded-md border border-verdigris/40 bg-void px-4 py-3">
              <p className="text-sm text-verdigris">
                Opened a terminal in{' '}
                <span className="font-mono text-ivory">{launched.dir || root}</span>. When the agent
                says it is done, press Rescan here to confirm.
              </p>
            </div>
          )}

          {copied && (
            <p role="status" aria-live="polite" className="text-[12px] text-verdigris">
              Copied
            </p>
          )}
          {launchError !== null && <Problem error={launchError} />}
          {copyError !== null && <Problem error={copyError} />}

          <div className="flex flex-wrap justify-end gap-2 pt-1">
            {launched ? (
              <>
                <DialogClose asChild>
                  <Button type="button" variant="ghost">
                    Close
                  </Button>
                </DialogClose>
                {onRescan && (
                  <Button type="button" variant="primary" onClick={onRescan}>
                    Rescan
                  </Button>
                )}
              </>
            ) : (
              <>
                <DialogClose asChild>
                  <Button type="button" variant="ghost" disabled={busy !== null}>
                    Cancel
                  </Button>
                </DialogClose>
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => void copyReport()}
                  disabled={!canCopy}
                  loading={busy === 'copy'}
                >
                  {busy === 'copy' ? 'Copying…' : 'Copy report'}
                </Button>
                <Button type="submit" variant="primary" disabled={!canLaunch} loading={busy === 'launch'}>
                  {busy === 'launch' ? 'Launching…' : 'Launch agent'}
                </Button>
              </>
            )}
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}
