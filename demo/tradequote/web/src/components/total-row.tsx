import type { ReactNode } from 'react'

// One line of a totals block: label, dotted leader, figure.
export function TotalRow({ label, note, value }: { label: string; note?: ReactNode; value: string }) {
  return (
    <div className="flex items-baseline gap-2 text-sm">
      <span>
        {label}
        {note && <span className="text-muted-foreground"> {note}</span>}
      </span>
      <span aria-hidden="true" className="ticket-leader min-w-4 flex-1 translate-y-[-3px]" />
      <span className="tabular-nums">{value}</span>
    </div>
  )
}
