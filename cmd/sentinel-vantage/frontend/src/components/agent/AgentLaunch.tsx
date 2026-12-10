import { useEffect, useId, useRef, useState } from 'react'
import { AnimatePresence, motion, useReducedMotion } from 'motion/react'
import { ChevronDown, Copy } from 'lucide-react'
import { api, type AgentLaunchResult, type AgentsResponse } from '../../lib/api'
import { copyText } from '../../lib/clipboard'
import { useAgentChoice } from '../../lib/useAgentChoice'
import { cn } from '../../lib/utils'
import { AgentPicker } from '../dragnet/AgentPicker'
import type { AgentChoice } from '../dragnet/NextStep'
import { Button } from '../ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '../ui/dialog'

const NO_START =
  'Your agent did not start. Open Settings to check the terminal, then try again. Nothing was written to your app.'

/** The core's own words when it gave some; a plain sentence otherwise, never raw JSON. */
function launchProblem(e: unknown): string {
  const err = e as { status?: number; message?: string } | null
  const message = err?.message?.trim()
  // A bare "not found" means the route itself is missing (an older core still running).
  if (err?.status === 404 && (!message || /^(404 )?(page )?not found$/i.test(message))) {
    return 'This core build has no agent launcher yet. Restart Sentinel (make stop, then make dev).'
  }
  return message || 'The core did not answer, so your agent was not started.'
}

/** The dry run: exactly what the agent will be asked, for copying. Read-only. */
function PromptDialog({
  open,
  onClose,
  onClosed,
  appId,
  items,
  analyze,
  choice,
}: {
  open: boolean
  onClose: () => void
  /** Runs after the exit animation, so the caller can drop the captured choice. */
  onClosed?: () => void
  appId: number
  items?: string[]
  analyze?: boolean
  choice: AgentChoice
}) {
  const descriptionId = useId()
  const [prompt, setPrompt] = useState('')
  const [problem, setProblem] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [copied, setCopied] = useState<'idle' | 'done' | 'failed'>('idle')
  const itemsKey = items?.join('|') ?? ''

  useEffect(() => {
    let alive = true
    setLoading(true)
    setProblem(null)
    setPrompt('')
    setCopied('idle')
    api
      .agentLaunch(appId, {
        agent: choice.agent,
        model: choice.model || undefined,
        dryRun: true,
        ...(analyze ? { analyze: true } : { items }),
      })
      .then((result) => {
        if (!alive) return
        if (result.prompt?.trim()) setPrompt(result.prompt)
        else setProblem('The core did not return the brief.')
      })
      .catch((e) => {
        if (alive) setProblem(launchProblem(e))
      })
      .finally(() => {
        if (alive) setLoading(false)
      })
    return () => {
      alive = false
    }
    // `itemsKey` stands in for the array so a new list does not refetch an old one.
  }, [appId, analyze, itemsKey, choice.agent, choice.model])

  async function copy() {
    if (!prompt) return
    setCopied((await copyText(prompt)) ? 'done' : 'failed')
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()} onExitComplete={onClosed}>
      <DialogContent aria-describedby={descriptionId} className="w-[min(760px,calc(100vw-2rem))]">
        <DialogTitle>What your agent will be asked</DialogTitle>
        <DialogDescription id={descriptionId}>
          This is exactly the brief your agent gets: your app, what Sentinel already found, and the
          rules it works under. Nothing was sent anywhere. Copy it if you would rather run it
          yourself.
        </DialogDescription>

        {loading && <p className="mt-4 text-[13px] text-ash">Asking the core for the brief…</p>}
        {problem && (
          <p role="alert" className="mt-4 text-[13px] leading-relaxed text-gold">
            {problem}
          </p>
        )}

        {prompt && (
          <textarea
            readOnly
            value={prompt}
            aria-label="The brief for your agent"
            spellCheck={false}
            className="scroll-thin mt-4 h-[min(46vh,360px)] w-full resize-none rounded-md border border-seam bg-void px-3 py-2 font-mono text-[11px] leading-relaxed text-ash focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
            onFocus={(e) => e.currentTarget.select()}
          />
        )}

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <p role="status" className="text-[11px] text-ash">
            {copied === 'done'
              ? 'Copied to the clipboard.'
              : copied === 'failed'
                ? 'The clipboard is not available here. Select the text and copy it yourself.'
                : ''}
          </p>
          <Button type="button" variant="secondary" disabled={!prompt} onClick={() => void copy()}>
            <Copy className="size-4" strokeWidth={1.5} aria-hidden />
            {copied === 'done' ? 'Copied' : 'Copy brief'}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}

/**
 * The one split button that hands a section's work to the user's own coding
 * agent. The main part launches with the remembered agent and model; the
 * chevron opens the same picker Dragnet and Tripwire use. The request is this
 * component's: the parent passes what to hand over (`items` or `analyze`) and
 * hears about a launch that really opened a terminal.
 *
 * "Show the prompt" answers the dry run instead, so the user can read or copy
 * the brief and run it themselves. Nothing here writes to the app.
 */
export type AgentLaunchProps = {
  appId: number
  /** The ids to hand over. Exactly one of `items` or `analyze` is sent. */
  items?: string[]
  /** A read-only session: the agent writes the plan itself through the MCP tool. */
  analyze?: boolean
  /** The action on the button; the picker's chevron sits beside it. */
  label: string
  disabled?: boolean
  /** Called only when a terminal really opened. */
  onLaunched?: (result: AgentLaunchResult) => void
  variant?: 'primary' | 'secondary'
  /** "up" keeps the panel inside the viewport above a sticky action bar. */
  placement?: 'up' | 'down'
  align?: 'start' | 'end' | 'center'
  /** A narrow column: show the agent's name only, and nothing until one is chosen. */
  dense?: boolean
  /** Fill the width its column gives it. */
  wide?: boolean
  size?: 'sm' | 'md' | 'lg'
  /** The screen's own list and choice, when several buttons share one hook. */
  agents?: AgentsResponse | null
  choice?: AgentChoice | null
  onChoice?: (c: AgentChoice) => void
}

function LaunchButton({
  agents,
  choice,
  saveChoice,
  appId,
  items,
  analyze,
  label,
  disabled = false,
  onLaunched,
  variant = 'primary',
  placement = 'up',
  align = 'end',
  dense = false,
  wide = false,
  size = 'md',
}: AgentLaunchProps & {
  agents: AgentsResponse | null
  choice: AgentChoice | null
  saveChoice: (c: AgentChoice) => void
}) {
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [note, setNote] = useState<{ tone: 'ok' | 'bad'; text: string } | null>(null)
  const [showPrompt, setShowPrompt] = useState(false)
  /** Held while the dialog closes so its exit animation can run. */
  const [promptFor, setPromptFor] = useState<AgentChoice | null>(null)
  const reduce = useReducedMotion()
  const wrap = useRef<HTMLDivElement>(null)
  const chevron = useRef<HTMLButtonElement>(null)
  const currentApp = useRef(appId)
  currentApp.current = appId
  const itemsKey = items?.join('|') ?? ''

  // A different app or a different selection is a different hand-off: the last
  // note no longer describes it.
  useEffect(() => {
    setNote(null)
  }, [appId, itemsKey, analyze])

  // An outside press closes the picker, as the split button in NextStep does.
  useEffect(() => {
    if (!open) return
    function outside(e: MouseEvent) {
      if (!wrap.current?.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', outside)
    return () => document.removeEventListener('mousedown', outside)
  }, [open])

  const canHandOff = Boolean(analyze || (items && items.length > 0))
  const fallback = agents?.agents.find((a) => a.installed) ?? agents?.agents[0]
  const promptChoice: AgentChoice | null =
    choice ?? (fallback ? { agent: fallback.id, model: '' } : null)

  if (!agents) {
    return (
      <div
        className={cn(
          'flex flex-col gap-1',
          align === 'center' ? 'items-center' : align === 'start' ? 'items-start' : 'items-end',
        )}
      >
        <Button
          variant={variant}
          size={size}
          className={cn('h-auto min-h-10 whitespace-normal py-1.5 sm:whitespace-nowrap', wide && 'min-w-[15rem]')}
          disabled
          title="Restart Sentinel to find the agents on this machine"
        >
          {label} — agents not available
        </Button>
      </div>
    )
  }

  const noTerminal = !agents.terminal.found
  const agentName = choice
    ? (agents.agents.find((a) => a.id === choice.agent)?.name ?? choice.agent)
    : ''
  const chosenText = choice
    ? dense
      ? agentName
      : choice.model
        ? `${agentName} · ${choice.model}`
        : `${agentName} · default model`
    : dense
      ? ''
      : 'choose agent'

  function close(refocus: boolean) {
    setOpen(false)
    if (refocus) window.requestAnimationFrame(() => chevron.current?.focus())
  }

  async function launch(c: AgentChoice) {
    if (busy) return
    saveChoice(c)
    setBusy(true)
    setNote(null)
    try {
      const result = await api.agentLaunch(appId, {
        agent: c.agent,
        model: c.model || undefined,
        ...(analyze ? { analyze: true } : { items }),
      })
      // A note belongs to the app it was started on; the parent is always told,
      // so a wait for this app's plan survives a switch.
      const current = currentApp.current === appId
      if (!result.launched) {
        if (current) setNote({ tone: 'bad', text: NO_START })
        return
      }
      if (current)
        setNote({ tone: 'ok', text: `Your agent is working in ${result.terminal || 'a terminal'}.` })
      onLaunched?.(result)
    } catch (e) {
      if (currentApp.current === appId) setNote({ tone: 'bad', text: launchProblem(e) })
    } finally {
      setBusy(false)
    }
  }

  return (
    <div
      className={cn(
        'flex flex-col gap-1',
        align === 'center' ? 'items-center' : align === 'start' ? 'items-start' : 'items-end',
      )}
    >
      <div ref={wrap} className="relative inline-flex max-w-full">
        <Button
          type="button"
          variant={variant}
          size={size}
          className={cn(
            'h-auto min-h-10 min-w-0 flex-1 whitespace-normal py-1.5 sm:whitespace-nowrap',
            wide && 'min-w-[calc(15rem-2.25rem)]',
          )}
          title={choice ? undefined : 'Choose the agent and model'}
          disabled={disabled || noTerminal || !canHandOff || busy}
          loading={busy}
          onClick={() => (choice ? void launch(choice) : setOpen((o) => !o))}
        >
          {label}
          {chosenText && (
            <span className="font-mono text-[11px] font-normal opacity-70 sm:whitespace-nowrap">
              {chosenText}
            </span>
          )}
        </Button>
        <Button
          ref={chevron}
          type="button"
          variant={variant}
          size={size}
          className="w-9 border-l-0 px-0 whitespace-nowrap"
          aria-label={`Choose the agent and model for ${label}`}
          aria-haspopup="dialog"
          aria-expanded={open}
          disabled={noTerminal || busy}
          onClick={() => setOpen((o) => !o)}
        >
          <ChevronDown className="size-4" strokeWidth={1.5} aria-hidden />
        </Button>
        <AnimatePresence>
          {open && (
            <motion.div
              key="picker"
              initial={
                reduce ? { opacity: 0 } : { opacity: 0, y: placement === 'up' ? 4 : -4, scale: 0.98 }
              }
              animate={reduce ? { opacity: 1 } : { opacity: 1, y: 0, scale: 1 }}
              exit={
                reduce ? { opacity: 0 } : { opacity: 0, y: placement === 'up' ? 4 : -4, scale: 0.98 }
              }
              transition={{ duration: reduce ? 0 : 0.14, ease: 'easeOut' }}
              className={cn(
                'absolute z-40 text-left',
                placement === 'up' ? 'bottom-full mb-2' : 'top-full mt-2',
                align === 'center'
                  ? 'left-1/2 -translate-x-1/2'
                  : align === 'start'
                    ? 'left-0'
                    : 'right-0',
              )}
            >
              <AgentPicker
                agents={agents}
                choice={choice}
                canLaunch={!noTerminal && canHandOff && !disabled}
                onUse={(c) => {
                  close(false)
                  void launch(c)
                }}
                onSave={(c) => {
                  saveChoice(c)
                  close(true)
                }}
                onEscape={() => close(true)}
              />
            </motion.div>
          )}
        </AnimatePresence>
      </div>

      <div
        className={cn(
          'flex flex-wrap items-center gap-x-3 gap-y-1',
          align === 'center' && 'justify-center',
        )}
      >
        {noTerminal && (
          <p className="max-w-[36ch] text-[11px] leading-relaxed text-ash">
            No terminal found on this machine, so your agent cannot start. Set SENTINEL_TERMINAL,
            then try again.
          </p>
        )}
        <button
          type="button"
          className="text-[11px] text-ash underline decoration-seam underline-offset-2 transition-colors hover:text-ivory disabled:opacity-50 disabled:hover:text-ash"
          disabled={!canHandOff || !promptChoice}
          onClick={() => {
            if (!promptChoice) return
            setPromptFor(promptChoice)
            setShowPrompt(true)
          }}
        >
          Show the prompt
        </button>
      </div>

      {note && (
        <p
          role={note.tone === 'bad' ? 'alert' : 'status'}
          className={cn(
            'max-w-[46ch] text-[11px] leading-relaxed',
            align === 'center' && 'text-center',
            note.tone === 'bad' ? 'text-ember' : 'text-verdigris',
          )}
        >
          {note.text}
        </p>
      )}

      {promptFor && (
        <PromptDialog
          open={showPrompt}
          onClose={() => setShowPrompt(false)}
          onClosed={() => setPromptFor(null)}
          appId={appId}
          items={items}
          analyze={analyze}
          choice={promptFor}
        />
      )}
    </div>
  )
}

/**
 * The shared launcher. On its own it remembers the agent and model through
 * useAgentChoice; a screen with more than one button passes its own `agents`,
 * `choice` and `onChoice` so every button shows the same remembered choice.
 */
export function AgentLaunch(props: AgentLaunchProps) {
  if (props.agents !== undefined) {
    return (
      <LaunchButton
        {...props}
        agents={props.agents}
        choice={props.choice ?? null}
        saveChoice={props.onChoice ?? (() => {})}
      />
    )
  }
  return <OwnedLaunch {...props} />
}

function OwnedLaunch(props: AgentLaunchProps) {
  const { agents, choice, setChoice } = useAgentChoice()
  return <LaunchButton {...props} agents={agents} choice={choice} saveChoice={setChoice} />
}
