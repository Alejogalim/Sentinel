import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  api,
  type LineupCaseDetail,
  type LineupChannel,
  type LineupDraft,
  type LineupHost,
  type LineupMissing,
  type LineupReport,
} from '../../lib/api'
import { openExternal } from '../../lib/openExternal'
import { Badge } from '../ui/badge'
import { Button } from '../ui/button'
import { AgentLaunch } from '../agent/AgentLaunch'
import { navigateTo } from '../perimeter/nav'
import { NoticeDialog } from './NoticeDialog'
import { providerName, readProblem, saveBlob, strengthSentence } from './format'

/** Which channel the host and the suspect's address point at. */
function recommendedChannel(host: LineupHost | null, url?: string): string {
  if (url) {
    if (/apps\.apple\.com/i.test(url)) return 'apple_app_store'
    if (/play\.google\.com/i.test(url)) return 'google_play'
  }
  const provider = host?.provider ?? ''
  if (provider === 'vercel') return 'vercel'
  if (provider === 'netlify') return 'netlify'
  if (provider === 'cloudflare') return 'cloudflare'
  if (provider === 'aws') return 'aws'
  if (provider === 'github_repo' || provider === 'github_pages') return 'github_dmca'
  if (host?.abuseContact) return 'host_abuse'
  return 'dmca_generic'
}

type DraftDialogState = {
  draft: LineupDraft
  /** null: the dialog asks the core for the fresh missing fields on open. */
  missing: LineupMissing[] | null
  channel: LineupChannel | null
  noticeId: number | null
}

/**
 * Everything the user does after the evidence exists: who hosts it, which
 * channel to write to, the draft, the pack, authorship proof, and the hand-off
 * to their own agent. Below Strong the draft is not offered at all.
 */
export function ActPanel({
  appId,
  detail,
  report,
  reload,
  onCompareAgain,
  onAgentRunning,
}: {
  appId: number
  detail: LineupCaseDetail
  report: LineupReport | null
  /** Re-reads the case; the caller also returns the fresh detail. */
  reload: () => Promise<LineupCaseDetail | null>
  onCompareAgain: () => void
  onAgentRunning: () => void
}) {
  const [channels, setChannels] = useState<LineupChannel[] | null>(null)
  const [channelsProblem, setChannelsProblem] = useState<string | null>(null)
  const [host, setHost] = useState<LineupHost | null>(null)
  const [hostProblem, setHostProblem] = useState<string | null>(null)
  const [hostLoading, setHostLoading] = useState(false)
  const [channelId, setChannelId] = useState('')
  const [drafting, setDrafting] = useState(false)
  const [draftProblem, setDraftProblem] = useState<string | null>(null)
  const [dialog, setDialog] = useState<DraftDialogState | null>(null)
  const [exporting, setExporting] = useState(false)
  const [exportProblem, setExportProblem] = useState<string | null>(null)
  const [note, setNote] = useState<string | null>(null)
  /** Once the user picks a channel, a late host answer must not move it. */
  const chosen = useRef(false)

  // A repo's host is GitHub; the lookup answers for it too.
  const url = detail.suspect.url ?? detail.suspect.repo
  const strength = report?.verdict.strength ?? detail.strength
  const canDraft = strength === 'proof' || strength === 'strong'
  const next = report?.verdict.next ?? []

  useEffect(() => {
    let alive = true
    api
      .lineupChannels()
      .then((list) => {
        if (alive) setChannels(Array.isArray(list) ? list : [])
      })
      .catch((e) => {
        if (alive) setChannelsProblem(readProblem(e).message)
      })
    return () => {
      alive = false
    }
  }, [])

  // Nothing is fetched on view: the site is contacted only when the user asks,
  // and the lookup sits behind the comparison so evidence and pack come first.
  useEffect(() => {
    setHost(null)
    setHostProblem(null)
    setHostLoading(false)
  }, [url])

  const findHost = useCallback(async () => {
    if (!url || hostLoading) return
    setHostLoading(true)
    setHostProblem(null)
    try {
      setHost(await api.lineupHost(url))
    } catch (e) {
      setHost(null)
      setHostProblem(readProblem(e).message)
    } finally {
      setHostLoading(false)
    }
  }, [hostLoading, url])

  // The recommended channel leads the list; the rest keep the core's order.
  const ordered = useMemo(() => {
    if (!channels) return []
    const first = recommendedChannel(host, url)
    const recommended = channels.find((c) => c.id === first)
    if (!recommended) return channels
    return [recommended, ...channels.filter((c) => c.id !== first)]
  }, [channels, host, url])

  // The recommendation leads the list and stays selected until the user picks.
  // A host answer can change it, so an untouched list follows the new first.
  useEffect(() => {
    if (chosen.current || ordered.length === 0) return
    setChannelId(ordered[0].id)
  }, [ordered])

  const selected = ordered.find((c) => c.id === channelId) ?? null
  const recommendedId = ordered[0]?.id

  const draft = useCallback(async () => {
    if (!report || !selected || drafting) return
    setDrafting(true)
    setDraftProblem(null)
    try {
      const res = await api.lineupNotice({
        caseId: detail.id,
        reportId: report.id,
        channel: selected.id,
      })
      // The answer names the stored draft. Reload anyway so the case's new
      // notice_ready status and the draft list are on screen behind the dialog.
      await reload()
      setDialog({
        draft: res.draft,
        missing: res.missing ?? [],
        channel: selected,
        noticeId: res.id ?? null,
      })
    } catch (e) {
      const problem = readProblem(e)
      setDraftProblem(
        problem.hint ? `${problem.message} ${problem.hint}` : problem.message,
      )
    } finally {
      setDrafting(false)
    }
  }, [detail.id, drafting, reload, report, selected])

  async function exportPack() {
    if (!report || exporting) return
    setExporting(true)
    setExportProblem(null)
    try {
      const blob = await api.lineupExport(report.id)
      saveBlob(blob, `lineup-case-${detail.id}-${report.id}.zip`)
      setNote('Saved the signed pack. VERIFY.txt inside explains how to check it offline.')
    } catch (e) {
      setExportProblem(readProblem(e).message)
    } finally {
      setExporting(false)
    }
  }

  function openStored(notice: LineupCaseDetail['notices'][number]) {
    const channel = ordered.find((c) => c.id === notice.channel) ?? null
    setDialog({
      draft: {
        channel: notice.channel,
        recipient: notice.recipient,
        subject: notice.subject,
        body: notice.body,
      },
      // The stored answer was computed when the draft was written. The dialog
      // asks the core again, so a `[…]` left in a reopened draft is flagged.
      missing: null,
      channel,
      noticeId: notice.id,
    })
  }

  return (
    <section aria-labelledby="lineup-act" className="space-y-3 border border-seam p-5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 id="lineup-act" className="text-[13px] font-semibold tracking-wide text-ivory">
          Act
        </h3>
        <span className="text-[11px] text-ash">Nothing is sent from Sentinel.</span>
      </div>

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <div>
          <p className="text-[11px] uppercase tracking-widest text-ash">Who hosts it</p>
          {!url ? (
            <p className="mt-1 text-[12px] leading-relaxed text-ash">
              This case has no address, so there is no host to look up. Compare a URL to find one.
            </p>
          ) : host ? (
            <>
              <p className="mt-1 text-[13px] text-ivory">
                {providerName(host.provider)}
                {host.abuseContact && (
                  <span className="ml-2 font-mono text-[11px] text-ash">{host.abuseContact}</span>
                )}
              </p>
              {host.evidence.length > 0 && (
                <p className="mt-1 text-[11px] leading-snug text-ash">
                  {host.evidence.join(' · ')} — claimed by the site, so a hint rather than proof.
                </p>
              )}
              {host.form && (
                <button
                  type="button"
                  className="mt-1 text-[11px] text-ivory underline decoration-seam underline-offset-2"
                  onClick={() => host.form && openExternal(host.form)}
                >
                  Their report form
                </button>
              )}
            </>
          ) : hostLoading ? (
            <p className="mt-1 text-[12px] text-ash">
              Looking up the host. This one request reads the site’s headers and DNS.
            </p>
          ) : (
            <p className="mt-1 text-[12px] leading-relaxed text-ash">
              {hostProblem
                ? `Could not look up the host: ${hostProblem}`
                : report
                  ? 'Not looked up yet. Nothing contacts the site until you ask.'
                  : 'The lookup comes after a comparison, when there is evidence to file.'}
            </p>
          )}
          {!host && url && (
            <Button
              type="button"
              variant="secondary"
              size="sm"
              className="mt-1.5"
              loading={hostLoading}
              disabled={hostLoading || !report}
              title={report ? undefined : 'Compare first: the host lookup follows a run.'}
              onClick={() => void findHost()}
            >
              Find who hosts it
            </Button>
          )}
        </div>

        <div>
          <p className="text-[11px] uppercase tracking-widest text-ash">Where to send</p>
          {channelsProblem ? (
            <p className="mt-1 text-[12px] text-ash">{channelsProblem}</p>
          ) : channels === null ? (
            <p className="mt-1 text-[12px] text-ash">Reading the channels…</p>
          ) : ordered.length === 0 ? (
            <p className="mt-1 text-[12px] text-ash">This core lists no channels yet.</p>
          ) : (
            <fieldset className="mt-1">
              <legend className="sr-only">Notice channel</legend>
              <div className="scroll-thin max-h-52 space-y-1 overflow-y-auto pr-1">
                {ordered.map((c) => (
                  <label
                    key={c.id}
                    className="flex cursor-pointer items-start gap-2 text-[12px] text-ivory"
                  >
                    <input
                      type="radio"
                      name="lineup-channel"
                      value={c.id}
                      checked={channelId === c.id}
                      onChange={() => {
                        chosen.current = true
                        setChannelId(c.id)
                      }}
                      className="mt-0.5 size-4 shrink-0 cursor-pointer accent-gold"
                    />
                    <span className="min-w-0">
                      <span className="flex flex-wrap items-center gap-2">
                        {c.name}
                        {c.id === recommendedId && <Badge tone="gold">recommended</Badge>}
                      </span>
                      <span className="block truncate text-[11px] text-ash" title={c.where}>
                        {c.where || 'no public address'}
                      </span>
                    </span>
                  </label>
                ))}
              </div>
            </fieldset>
          )}
          {selected?.notes && (
            <p className="mt-2 text-[11px] leading-snug text-ash">{selected.notes}</p>
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 border-t border-seam/60 pt-4">
        {canDraft ? (
          <Button
            type="button"
            variant="primary"
            size="sm"
            loading={drafting}
            disabled={drafting || !selected || !report}
            onClick={() => void draft()}
          >
            Draft notice
          </Button>
        ) : (
          <p className="max-w-[52ch] text-[12px] leading-relaxed text-ash">
            Not enough to send yet. {report ? strengthSentence(strength) : ''}
            {next.length > 0 && ` Next: ${next.slice(0, 2).join(' ')}`}
          </p>
        )}
        <Button
          type="button"
          variant="secondary"
          size="sm"
          loading={exporting}
          disabled={exporting || !report}
          title={report ? undefined : 'Compare first: the pack carries the comparison.'}
          onClick={() => void exportPack()}
        >
          Export signed pack
        </Button>
        <Button
          type="button"
          variant="secondary"
          size="sm"
          onClick={() => navigateTo('copies', 'witness')}
        >
          Prove authorship in Witness
        </Button>
        <Button type="button" variant="secondary" size="sm" onClick={onCompareAgain}>
          Compare again
        </Button>
        <AgentLaunch
          appId={appId}
          items={[`L-${detail.id}`]}
          label="Work this case with my agent"
          onLaunched={onAgentRunning}
        />
      </div>

      {draftProblem && (
        <p role="alert" className="text-[12px] leading-relaxed text-ember">
          {draftProblem}
        </p>
      )}
      {exportProblem && (
        <p role="alert" className="text-[12px] text-ember">
          {exportProblem}
        </p>
      )}
      {note && (
        <p role="status" className="text-[11px] text-ash">
          {note}
        </p>
      )}

      {detail.notices.length > 0 && (
        <div className="border-t border-seam/60 pt-3">
          <p className="text-[11px] uppercase tracking-widest text-ash">Drafts on this case</p>
          <ul className="mt-1 divide-y divide-seam/40">
            {detail.notices.map((n) => (
              <li key={n.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-1.5">
                <span className="min-w-0 flex-1 truncate text-[12px] text-ivory" title={n.subject}>
                  {n.subject}
                </span>
                <span className="text-[11px] text-ash">
                  {ordered.find((c) => c.id === n.channel)?.name ?? n.channel} ·{' '}
                  {n.sentAt ? `sent ${new Date(n.sentAt).toLocaleDateString()}` : 'not sent'}
                </span>
                <Button variant="ghost" size="sm" onClick={() => openStored(n)}>
                  Open
                </Button>
              </li>
            ))}
          </ul>
        </div>
      )}

      {dialog && (
        <NoticeDialog
          open
          onClose={() => setDialog(null)}
          draft={dialog.draft}
          missing={dialog.missing}
          channel={dialog.channel}
          noticeId={dialog.noticeId}
          onSent={() => {
            void reload()
            setNote('Marked as sent. The case moved to Notice sent.')
          }}
        />
      )}
    </section>
  )
}
