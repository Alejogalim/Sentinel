import { useCallback, useEffect, useId, useState } from 'react'
import { api, type LineupChannel, type LineupDraft, type LineupMissing } from '../../lib/api'
import { copyText } from '../../lib/clipboard'
import { openExternal } from '../../lib/openExternal'
import { navigateTo } from '../perimeter/nav'
import { Button } from '../ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '../ui/dialog'

/**
 * The draft notice, editable before it leaves. Sentinel never sends it: the
 * user copies it or opens the host's form, then says it went.
 */
export function NoticeDialog({
  open,
  onClose,
  draft,
  missing,
  channel,
  noticeId,
  onSent,
}: {
  open: boolean
  onClose: () => void
  draft: LineupDraft
  /** null asks the core for the fresh list when the dialog opens a stored draft. */
  missing: LineupMissing[] | null
  channel: LineupChannel | null
  /** The stored notice this draft was filed as; null when the core did not say. */
  noticeId: number | null
  onSent: () => void
}) {
  const descriptionId = useId()
  const [subject, setSubject] = useState(draft.subject)
  const [body, setBody] = useState(draft.body)
  const [liveMissing, setLiveMissing] = useState<LineupMissing[]>(missing ?? [])
  const [copied, setCopied] = useState<'idle' | 'done' | 'failed'>('idle')
  const [saving, setSaving] = useState(false)
  const [sending, setSending] = useState(false)
  const [problem, setProblem] = useState<string | null>(null)

  /**
   * Saves the text on screen. The core answers the fields still missing, so the
   * dialog shows the truth about the text the user is actually sending.
   */
  const save = useCallback(
    async (nextSubject: string, nextBody: string, quiet = false): Promise<boolean> => {
      if (noticeId === null) return true
      if (!quiet) setSaving(true)
      try {
        const res = await api.lineupNoticeUpdate(noticeId, { subject: nextSubject, body: nextBody })
        setLiveMissing(res.missing ?? [])
        return true
      } catch (e) {
        if (!quiet) {
          setProblem(
            e instanceof Error && e.message.trim() ? e.message : 'The core did not save the draft.',
          )
        }
        return false
      } finally {
        if (!quiet) setSaving(false)
      }
    },
    [noticeId],
  )

  // A new draft replaces the old text, even in a dialog that stays mounted. A
  // reopened draft comes with `missing` unknown: ask the core again, so a
  // `[…]` left in it is flagged instead of counting as filled in.
  useEffect(() => {
    setSubject(draft.subject)
    setBody(draft.body)
    setLiveMissing(missing ?? [])
    setCopied('idle')
    setProblem(null)
    if (missing === null && noticeId !== null) void save(draft.subject, draft.body, true)
  }, [draft, missing, noticeId, save])

  async function copy() {
    // Save first: the pack carries what the user last wrote, not the first draft.
    await save(subject, body)
    if (!(await copyText(`Subject: ${subject}\n\n${body}`))) {
      setCopied('failed')
      return
    }
    setCopied('done')
    window.setTimeout(() => setCopied('idle'), 2500)
  }

  function whereToSend(): string | null {
    const where = channel?.where?.trim()
    if (where && /^https?:\/\//i.test(where)) return where
    const recipient = draft.recipient?.trim()
    if (recipient && recipient.includes('@')) return `mailto:${recipient}`
    if (where && where.includes('@')) return `mailto:${where}`
    return null
  }

  async function markSent() {
    if (noticeId === null) return
    setSending(true)
    setProblem(null)
    try {
      // Mark as sent after saving, so the pack names the text that went out.
      if (!(await save(subject, body))) return
      await api.lineupNoticeSent(noticeId)
      onSent()
      onClose()
    } catch (e) {
      setProblem(e instanceof Error && e.message.trim() ? e.message : 'The core did not answer.')
    } finally {
      setSending(false)
    }
  }

  const target = whereToSend()

  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent
        aria-describedby={descriptionId}
        className="w-[min(820px,calc(100vw-2rem))]"
      >
        <DialogTitle>{channel ? channel.name : 'Draft notice'}</DialogTitle>
        <DialogDescription id={descriptionId}>
          This is a draft. Sentinel does not send it and does not contact anyone. Read it, change
          what you need, then copy it into the host’s form or your mail app.
        </DialogDescription>

        {liveMissing.length > 0 && (
          <div className="mt-4 border border-gold/40 px-3 py-2">
            <p className="text-[12px] text-gold">The draft is missing details only you can give:</p>
            <ul className="mt-1 list-inside list-disc text-[12px] text-ash">
              {liveMissing.map((m, i) => (
                <li key={typeof m === 'string' ? m : (m.key ?? i)}>
                  {typeof m === 'string' ? m : m.label || m.key}
                </li>
              ))}
            </ul>
            <button
              type="button"
              className="mt-2 text-[12px] text-ivory underline decoration-seam underline-offset-2"
              onClick={() => {
                onClose()
                navigateTo('settings', 'general')
              }}
            >
              Fill them in Settings → Notice details
            </button>
          </div>
        )}

        <label className="mt-4 block text-[11px] uppercase tracking-widest text-ash" htmlFor="notice-subject">
          Subject
        </label>
        <input
          id="notice-subject"
          value={subject}
          onChange={(e) => setSubject(e.target.value)}
          className="mt-1 h-9 w-full border border-seam bg-transparent px-3 text-[13px] text-ivory focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
        />

        <label className="mt-3 block text-[11px] uppercase tracking-widest text-ash" htmlFor="notice-body">
          Body
        </label>
        <textarea
          id="notice-body"
          value={body}
          onChange={(e) => setBody(e.target.value)}
          spellCheck={false}
          className="scroll-thin mt-1 h-[min(40vh,320px)] w-full resize-y border border-seam bg-transparent px-3 py-2 font-mono text-[11px] leading-relaxed text-ivory focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
        />

        {draft.attachments && draft.attachments.length > 0 && (
          <p className="mt-2 text-[11px] leading-snug text-ash">
            Attach when you send: {draft.attachments.join(', ')}. The signed pack has them all.
          </p>
        )}

        {channel?.notes && <p className="mt-2 text-[11px] leading-snug text-ash">{channel.notes}</p>}

        {problem && (
          <p role="alert" className="mt-3 text-[12px] text-ember">
            {problem}
          </p>
        )}

        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-seam/60 pt-4">
          <p role="status" className="text-[11px] text-ash">
            {copied === 'done' ? 'Copied with its subject.' : copied === 'failed' ? 'The clipboard is not available; select the text and copy it.' : ''}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              loading={saving}
              disabled={saving}
              onClick={() => void copy()}
            >
              {copied === 'done' ? 'Copied' : 'Copy'}
            </Button>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={!target}
              title={target ? undefined : 'This channel has no form or address to open.'}
              onClick={() => target && openExternal(target)}
            >
              Open where to send
            </Button>
            <Button
              type="button"
              variant="primary"
              size="sm"
              loading={sending}
              disabled={sending || noticeId === null}
              title={noticeId === null ? 'The notice was not stored, so it cannot be marked sent.' : undefined}
              onClick={() => void markSent()}
            >
              Mark as sent
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  )
}
