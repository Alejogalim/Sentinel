import { useEffect, useId, useState } from 'react'
import type { Consent } from '../lib/api'
import { Button } from './ui/button'
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogTitle } from './ui/dialog'

/**
 * ConsentDialog is the cloud gate: it shows the exact redacted chunks a scan
 * would send and nothing else. The text below is what the model receives, so
 * approving it is a decision about real bytes, not a description of them.
 */
export function ConsentDialog({
  open,
  onOpenChange,
  consent,
  appName,
  onAccept,
  busy,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  consent: Consent | null
  appName: string
  onAccept: () => void
  busy: boolean
}) {
  const labelId = useId()
  const [expanded, setExpanded] = useState<number | null>(null)

  // Collapse on close so a reopen for another app starts at its headers only.
  useEffect(() => {
    if (!open) setExpanded(null)
  }, [open])
  const chunks = consent?.chunks ?? []
  const lines = chunks.reduce((n, c) => n + (c.endLine - c.line + 1), 0)

  return (
    <Dialog open={open} onOpenChange={(next) => !busy && onOpenChange(next)}>
      <DialogContent
        aria-describedby="consent-desc"
        className="w-[min(720px,calc(100vw-2rem))]"
      >
        <DialogTitle>Send redacted code to the cloud model?</DialogTitle>
        <DialogDescription id="consent-desc">
          AI triage reads {appName} to catch logic the rules miss. These are the exact chunks
          that leave this machine, after secrets are replaced with placeholders. Your files are
          not uploaded as a repo.
        </DialogDescription>

        {consent && (
          <div className="mt-4 flex flex-wrap items-baseline gap-x-4 gap-y-1 text-xs text-ash">
            <span>
              <span className="text-ivory">{chunks.length}</span> chunk(s) ·{' '}
              <span className="text-ivory">{lines}</span> line(s)
            </span>
            <span>
              <span className="text-verdigris">{consent.redactions}</span> value(s) redacted
            </span>
          </div>
        )}

        <div
          role="group"
          aria-labelledby={labelId}
          className="scroll-thin mt-3 max-h-80 overflow-auto rounded-md border border-seam bg-void"
        >
          <span id={labelId} className="sr-only">
            Redacted chunks
          </span>
          {chunks.length === 0 ? (
            <p className="p-4 text-sm text-ash">
              Nothing in this app is worth sending: the scan has no body a model would read. Run
              a rule-only scan instead.
            </p>
          ) : (
            <ul className="divide-y divide-seam/70">
              {chunks.map((c) => {
                const openChunk = expanded === c.index
                return (
                  <li key={c.index}>
                    <button
                      type="button"
                      aria-expanded={openChunk}
                      onClick={() => setExpanded(openChunk ? null : c.index)}
                      className="flex w-full items-center justify-between gap-3 px-3 py-2 text-left text-[11px] text-ash hover:bg-raised/50"
                    >
                      <span className="font-mono">
                        chunk {c.index + 1} · lines {c.line}–{c.endLine}
                      </span>
                      <span className="text-ash/70">{openChunk ? 'hide' : 'show'}</span>
                    </button>
                    {openChunk && (
                      <pre className="scroll-thin max-h-56 overflow-auto whitespace-pre-wrap break-words bg-void px-3 pb-3 font-mono text-[11px] leading-relaxed text-ivory/90">
                        {c.text}
                      </pre>
                    )}
                  </li>
                )
              })}
            </ul>
          )}
        </div>

        <div className="mt-5 flex flex-wrap justify-end gap-2">
          <DialogClose asChild>
            <Button type="button" variant="ghost" disabled={busy}>
              Not now
            </Button>
          </DialogClose>
          <Button
            type="button"
            variant="primary"
            onClick={onAccept}
            disabled={busy || chunks.length === 0}
          >
            {busy ? 'Sending…' : 'Send and scan'}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}
