import { useId } from 'react'
import { cn } from '../lib/utils'

type DiffTone = 'add' | 'remove' | 'hunk' | 'meta' | 'context'

const diffTone: Record<DiffTone, string> = {
  add: 'bg-verdigris/10 text-verdigris',
  remove: 'bg-ember/10 text-ember',
  hunk: 'text-ash',
  meta: 'text-ash',
  context: 'text-ivory/85',
}

function toneOf(line: string): DiffTone {
  // Content decides, not the first character: --- and +++ are file headers, not
  // a removal and an addition.
  if (line.startsWith('---') || line.startsWith('+++')) return 'meta'
  if (line.startsWith('@@')) return 'hunk'
  if (/^(diff |index |new file|deleted file|old mode|new mode|similarity |rename |Binary files)/.test(line))
    return 'meta'
  if (line.startsWith('+')) return 'add'
  if (line.startsWith('-')) return 'remove'
  return 'context'
}

/** A reviewable patch. Reads-only: nothing here writes to disk. */
export function Diff({ diff, files }: { diff: string; files: string[] }) {
  const labelId = useId()
  const lines = diff.replace(/\r\n/g, '\n').split('\n')
  if (lines.length > 1 && lines[lines.length - 1] === '') lines.pop()

  const added = lines.filter((l) => toneOf(l) === 'add').length
  const removed = lines.filter((l) => toneOf(l) === 'remove').length
  const empty = lines.join('').trim() === ''

  return (
    <figure className="mt-4">
      <figcaption
        id={labelId}
        className="flex flex-wrap items-baseline justify-between gap-2 text-xs text-ash"
      >
        <span>
          {files.length === 1
            ? `Proposed patch for ${files[0]}`
            : `Proposed patch across ${files.length} files`}
        </span>
        {!empty && (
          <span className="font-mono text-[11px]">
            <span className="text-verdigris">+{added}</span>{' '}
            <span className="text-ember">−{removed}</span>
          </span>
        )}
      </figcaption>
      <div
        role="group"
        aria-labelledby={labelId}
        tabIndex={0}
        className="scroll-thin mt-2 max-h-72 overflow-auto rounded-md border border-seam bg-void p-3 font-mono text-[11px] leading-relaxed"
      >
        {empty ? (
          <p className="text-ash">The core returned an empty patch.</p>
        ) : (
          <pre className="m-0">
            {lines.map((line, i) => (
              <span key={i} className={cn('block whitespace-pre px-1', diffTone[toneOf(line)])}>
                {line.length === 0 ? '\u00a0' : line}
              </span>
            ))}
          </pre>
        )}
      </div>
    </figure>
  )
}
