import { useEffect, useRef, useState } from 'react'
import { Button } from '../ui/button'
import { copyText } from '../../lib/clipboard'
import { cn } from '../../lib/utils'

/** A read-only code panel with a line gutter, like a file in review. */
export function CodeView({ name, text }: { name: string; text: string }) {
  const lines = text.replace(/\n$/, '').split('\n')
  return (
    <div className="scroll-thin flex max-h-[480px] overflow-auto">
      <div
        aria-hidden
        className="select-none border-r border-seam/60 px-3 py-4 text-right font-mono text-[11px] leading-[1.7] text-ash-dim"
      >
        {lines.map((_, i) => (
          <div key={i}>{i + 1}</div>
        ))}
      </div>
      <pre
        tabIndex={0}
        aria-label={`${name} contents`}
        className="min-w-0 flex-1 whitespace-pre-wrap break-words p-4 font-mono text-[11px] leading-[1.7] text-ivory"
      >
        {text}
      </pre>
    </div>
  )
}

export function CopyButton({
  text,
  label,
  srLabel,
}: {
  text: string
  label: string
  srLabel: string
}) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  const timer = useRef<number | undefined>(undefined)

  useEffect(
    () => () => {
      if (timer.current) window.clearTimeout(timer.current)
    },
    [],
  )

  async function copy() {
    const ok = await copyText(text)
    if (timer.current) window.clearTimeout(timer.current)
    setState(ok ? 'copied' : 'failed')
    timer.current = window.setTimeout(() => setState('idle'), 3000)
  }

  return (
    <span className="flex items-center gap-2">
      <Button
        type="button"
        variant="ghost"
        size="sm"
        className="h-7 px-2 text-[11px]"
        onClick={() => void copy()}
      >
        {label}
        <span className="sr-only">{srLabel}</span>
      </Button>
      <span
        role="status"
        aria-live="polite"
        className={cn('text-[11px]', state === 'failed' ? 'text-gold' : 'text-verdigris')}
      >
        {state === 'copied'
          ? 'Copied'
          : state === 'failed'
            ? 'Copy failed — select the text instead.'
            : ''}
      </span>
    </span>
  )
}
