import { cn } from '../../lib/utils'

type Tone = 'gold' | 'ash' | 'ember' | 'verdigris' | 'amber'

const tones: Record<Tone, string> = {
  gold: 'border-gold/40 text-gold',
  ash: 'border-seam text-ash',
  ember: 'border-ember/40 text-ember',
  verdigris: 'border-verdigris/40 text-verdigris',
  // Setup and search failures are not attacks: amber keeps ember reserved for
  // a real canary hit.
  amber: 'border-amber/40 text-amber',
}

export function Badge({
  tone = 'ash',
  className,
  ...props
}: React.HTMLAttributes<HTMLSpanElement> & { tone?: Tone }) {
  return (
    <span
      className={cn(
        'inline-flex shrink-0 items-center gap-1 whitespace-nowrap border px-2 py-1 text-[11px] font-medium tracking-wide',
        tones[tone],
        className,
      )}
      {...props}
    />
  )
}
