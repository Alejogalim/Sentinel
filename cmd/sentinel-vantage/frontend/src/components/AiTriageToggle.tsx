import { useId } from 'react'
import { cn } from '../lib/utils'
import { providerLabel, type AIAvailability } from '../lib/useAIStatus'

/**
 * The "AI triage" switch on the scan bar.
 *
 * It stays focusable when it is unavailable (aria-disabled, not disabled) so the
 * reason — linked with aria-describedby — is read out instead of the control
 * just vanishing from the tab order. State is never colour-only: the pill says
 * "on"/"off" and role="switch" carries aria-checked.
 */
export function AiTriageToggle({
  availability,
  enabled,
  onChange,
  busy = false,
}: {
  availability: AIAvailability
  enabled: boolean
  onChange: (next: boolean) => void
  /** A scan is in flight: the switch is visible but takes no input. */
  busy?: boolean
}) {
  const noteId = useId()
  const ready = availability.state === 'ready' && availability.ai.configured
  const blocked = !ready || busy
  const on = ready && enabled

  function note(): string {
    if (availability.state === 'checking') return 'Checking for an AI provider…'
    if (availability.state === 'unavailable') return `AI triage unavailable — ${availability.message}`
    const { ai } = availability
    if (!ai.configured)
      return 'AI triage off — set SENTINEL_AI_PROVIDER=ollama, or add a cloud key.'
    const model = ai.model.trim() || 'no model set'
    return ai.local
      ? `${providerLabel(ai.provider)} · ${model} · stays on this machine`
      : `${providerLabel(ai.provider)} · ${model} · cloud — you review before sending`
  }

  return (
    <div className="flex max-w-[24rem] flex-col items-end gap-1">
      <button
        type="button"
        role="switch"
        aria-checked={on}
        aria-disabled={blocked}
        aria-describedby={noteId}
        onClick={() => {
          if (blocked) return
          onChange(!enabled)
        }}
        className={cn(
          'inline-flex h-9 items-center gap-2 rounded-md border px-3 text-xs transition-colors',
          on ? 'border-gold/60 bg-raised text-ivory' : 'border-seam text-ash',
          blocked ? 'cursor-not-allowed opacity-60' : 'hover:border-gold/40 hover:text-ivory',
        )}
      >
        <span
          aria-hidden
          className={cn('size-1.5 rounded-full', on ? 'bg-gold' : 'bg-ash/40')}
        />
        AI triage
        <span aria-hidden className="text-[10px] text-ash/80">
          {on ? 'on' : 'off'}
        </span>
      </button>
      <p
        id={noteId}
        aria-live="polite"
        className="text-right text-[11px] leading-snug text-ash/80"
      >
        {note()}
      </p>
    </div>
  )
}
