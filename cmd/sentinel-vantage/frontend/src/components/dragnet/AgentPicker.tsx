import { useId, useState, type FormEvent, type KeyboardEvent } from 'react'
import type { AgentInfo, AgentsResponse } from '../../lib/api'
import { cn } from '../../lib/utils'
import { Button } from '../ui/button'
import type { AgentChoice } from './NextStep'

/** Same rule the core applies: a model name the core would reject is caught here first. */
const MODEL_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,99}$/

const inputClass =
  'h-9 w-full rounded-md border border-ash/40 bg-void px-3 text-[13px] text-ivory placeholder:text-ash disabled:opacity-60'
const labelClass = 'mb-1.5 block text-[12px] font-medium text-ash'

export type AgentPickerProps = {
  agents: AgentsResponse
  /** The remembered choice; null on first use, then the first installed agent is preselected. */
  choice: AgentChoice | null
  /** False when no terminal was found: launching is off, saving still works. */
  canLaunch: boolean
  onUse: (c: AgentChoice) => void
  onSave: (c: AgentChoice) => void
  /** Escape pressed inside the panel. */
  onEscape: () => void
}

/**
 * The agent and model picker shown under the Fix-with-agent split button.
 * Plain panel: the parent positions it and handles outside clicks.
 */
export function AgentPicker({ agents, choice, canLaunch, onUse, onSave, onEscape }: AgentPickerProps) {
  const hintId = useId()
  const listId = useId()
  const fallback = agents.agents.find((a) => a.installed) ?? agents.agents[0]
  const [agent, setAgent] = useState<string>(choice?.agent ?? fallback?.id ?? '')
  const [model, setModel] = useState(choice?.model ?? '')

  const picked: AgentInfo | undefined = agents.agents.find((a) => a.id === agent)
  const modelText = model.trim()
  const modelOk = modelText === '' || MODEL_PATTERN.test(modelText)
  const next: AgentChoice | null = picked && modelOk ? { agent: picked.id, model: modelText } : null
  const canSave = Boolean(next && picked?.installed)
  const canUse = canSave && canLaunch

  function pickAgent(id: string) {
    setAgent(id)
    setModel('')
  }

  function submit(e: FormEvent) {
    e.preventDefault()
    if (canUse && next) onUse(next)
  }

  function keyDown(e: KeyboardEvent) {
    if (e.key !== 'Escape') return
    e.stopPropagation()
    onEscape()
  }

  return (
    <div
      role="dialog"
      aria-label="Agent and model"
      onKeyDown={keyDown}
      className="w-[min(340px,calc(100vw-2rem))] rounded-[10px] border border-seam bg-basalt p-4 shadow-[0_24px_80px_rgba(0,0,0,0.55)] [animation:dialog-panel-in_240ms_cubic-bezier(0.22,1,0.36,1)]"
    >
      <form className="space-y-4" onSubmit={submit}>
        <div>
          <label htmlFor={`${listId}-agent`} className={labelClass}>
            Agent
          </label>
          <select
            id={`${listId}-agent`}
            value={agent}
            onChange={(e) => pickAgent(e.target.value)}
            autoFocus
            className={inputClass}
          >
            {agents.agents.map((a) => (
              <option key={a.id} value={a.id} disabled={!a.installed}>
                {a.installed ? a.name : `${a.name} (not installed)`}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label htmlFor={`${listId}-model`} className={labelClass}>
            Model <span className="text-ash-dim">(optional)</span>
          </label>
          <input
            id={`${listId}-model`}
            list={`${listId}-models`}
            value={model}
            onChange={(e) => setModel(e.target.value)}
            placeholder="Agent default"
            autoComplete="off"
            spellCheck={false}
            disabled={!picked}
            aria-invalid={!modelOk || undefined}
            aria-describedby={hintId}
            className={inputClass}
          />
          <datalist id={`${listId}-models`}>
            {picked?.models.map((m) => (
              <option key={m} value={m} />
            ))}
          </datalist>
        </div>

        <p id={hintId} role="note" className={cn('text-[11px]', modelOk ? 'text-ash' : 'text-ember')}>
          {!modelOk
            ? 'Use letters, digits and . _ : / @ - only, up to 100 characters.'
            : picked && !picked.installed
              ? `${picked.name} is not on your PATH, so it cannot be launched. Install it or pick another agent.`
              : !canLaunch
                ? 'No terminal found, so launching is off. Saving still works.'
                : 'Leave the model empty for the agent’s default. Any model name works.'}
        </p>

        <div className="flex justify-end gap-2 pt-1">
          <Button type="button" variant="secondary" size="sm" disabled={!canSave} onClick={() => next && onSave(next)}>
            Just save
          </Button>
          <Button type="submit" variant="primary" size="sm" disabled={!canUse}>
            Use and launch
          </Button>
        </div>
      </form>
    </div>
  )
}
