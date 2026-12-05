import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { api, CoreError, type ConsentChunk, type ConsentPreview } from '../lib/api'
import { Button } from './ui/button'
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogTitle } from './ui/dialog'

/** A core that predates the consent route is a normal case; say so plainly. */
function readConsentError(e: unknown): { message: string; hint: string } {
  const message = (e as Error)?.message?.trim() || 'The core did not answer.'
  if (e instanceof CoreError && (e.status === 404 || e.status === 501))
    return {
      message,
      hint: 'This core build cannot show what would be sent yet. You can still run the rule-only scan.',
    }
  return {
    message,
    hint: 'Nothing left this machine. You can still run the rule-only scan.',
  }
}

function lineRange(c: ConsentChunk) {
  return c.endLine > c.line ? `lines ${c.line}–${c.endLine}` : `line ${c.line}`
}

function count(n: number, one: string, many = `${one}s`) {
  return `${n} ${n === 1 ? one : many}`
}

/**
 * Cloud AI: the user sees exactly what would leave the machine before anything
 * does. Sending is the only action that sets consent — Cancel and scanning
 * without AI both leave the app untouched.
 */
export function ConsentDialog({
  open,
  onOpenChange,
  appId,
  appName,
  provider,
  model,
  onSend,
  onScanWithoutAI,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  appId: number
  appName: string
  provider: string
  model: string
  onSend: () => void
  onScanWithoutAI: () => void
}) {
  const [preview, setPreview] = useState<ConsentPreview | null>(null)
  const [loading, setLoading] = useState(false)
  const [problem, setProblem] = useState<{ message: string; hint: string } | null>(null)
  const seq = useRef(0)
  const listId = useId()

  const load = useCallback(async () => {
    const mine = ++seq.current
    setLoading(true)
    setPreview(null)
    setProblem(null)
    try {
      const next = await api.consent(appId)
      if (seq.current === mine) setPreview(next)
    } catch (e) {
      if (seq.current === mine) setProblem(readConsentError(e))
    } finally {
      if (seq.current === mine) setLoading(false)
    }
  }, [appId])

  useEffect(() => {
    if (!open) {
      // A close invalidates whatever is still in flight and clears the preview,
      // so reopening for another app never flashes the previous app's chunks.
      seq.current++
      setPreview(null)
      setProblem(null)
      setLoading(false)
      return
    }
    void load()
  }, [open, load])

  const shown = preview?.chunks ?? []
  const hidden = preview ? Math.max(0, preview.chunksTotal - shown.length) : 0
  const providerName = provider.trim() || 'the AI provider'

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        aria-describedby="consent-desc"
        className="w-[min(640px,calc(100vw-2rem))]"
      >
        <DialogTitle>
          {problem ? 'Consent preview unavailable' : 'Review what leaves this machine'}
        </DialogTitle>
        <DialogDescription id="consent-desc">
          {problem ? (
            'The core could not build the redacted preview. Nothing was sent, and the rule-only scan still works.'
          ) : (
            <>
              These snippets are redacted — this is all that would be sent to {providerName}{' '}
              {model.trim() ? `(${model.trim()}) ` : ''}to triage {appName}, and nothing is written to
              disk.
            </>
          )}
        </DialogDescription>

        {/* Always mounted so the count is announced when the preview arrives. */}
        <p role="status" className="sr-only">
          {loading
            ? 'Preparing the redacted preview…'
            : preview
              ? `${count(preview.chunksTotal, 'chunk')} and ${count(
                  preview.redactions,
                  'redaction',
                )} ready to review. Nothing has been sent.`
              : problem
                ? 'The preview could not be built. Nothing was sent.'
                : ''}
        </p>

        {loading && <p className="mt-4 text-sm text-ash">Preparing the preview…</p>}

        {problem && (
          <div role="alert" className="mt-4 rounded-md border border-ember/40 bg-void px-4 py-3">
            <p className="text-sm text-ember">{problem.message}</p>
            <p className="mt-1 text-xs text-ash">{problem.hint}</p>
          </div>
        )}

        {preview && !loading && (
          <>
            <div className="mt-4 flex flex-wrap items-baseline gap-x-2 gap-y-1 text-xs text-ash">
              <span className="text-ash">{count(preview.chunksTotal, 'chunk')}</span>
              <span aria-hidden className="text-seam">
                ·
              </span>
              <span className="text-ash">{count(preview.redactions, 'redaction')}</span>
              {hidden > 0 && (
                <>
                  <span aria-hidden className="text-seam">
                    ·
                  </span>
                  <span className="text-ash/80">showing the first {shown.length}</span>
                </>
              )}
            </div>

            <div
              role="group"
              aria-labelledby={listId}
              tabIndex={0}
              className="scroll-thin mt-2 max-h-64 overflow-auto rounded-md border border-seam bg-void p-3"
            >
              <p id={listId} className="sr-only">
                Redacted excerpts that would be sent, with their line ranges
              </p>
              {shown.length === 0 ? (
                <p className="text-sm text-ash">Nothing to send — no chunk needed triage.</p>
              ) : (
                <ol className="space-y-3">
                  {shown.map((c) => (
                    <li key={c.index}>
                      <div className="mb-1 font-mono text-[10px] text-ash/70">{lineRange(c)}</div>
                      <pre className="m-0 line-clamp-3 whitespace-pre-wrap break-words font-mono text-[11px] leading-relaxed text-ivory/90">
                        {c.text.trim() || '(empty excerpt)'}
                      </pre>
                    </li>
                  ))}
                </ol>
              )}
            </div>

            <p className="mt-3 text-[11px] text-ash/70">
              Redaction already happened in the core. Approving sends exactly this list; Cancel leaves
              everything on this machine.
            </p>
          </>
        )}

        <div className="mt-5 flex flex-wrap justify-end gap-2">
          {problem ? (
            <>
              <DialogClose asChild>
                <Button type="button" variant="ghost">
                  Close
                </Button>
              </DialogClose>
              <Button type="button" variant="secondary" onClick={() => void load()}>
                Try again
              </Button>
              <Button type="button" variant="primary" onClick={onScanWithoutAI}>
                Scan without AI
              </Button>
            </>
          ) : (
            <>
              <DialogClose asChild>
                <Button type="button" variant="ghost">
                  Cancel
                </Button>
              </DialogClose>
              <Button
                type="button"
                variant="primary"
                onClick={onSend}
                disabled={loading || !preview}
              >
                Send and scan
              </Button>
            </>
          )}
        </div>
      </DialogContent>
    </Dialog>
  )
}
