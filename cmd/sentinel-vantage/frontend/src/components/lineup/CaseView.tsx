import { ArrowLeft } from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import {
  api,
  type LineupCaseDetail,
  type LineupCaseStatus,
  type LineupClaim,
  type LineupCoverage,
  type LineupReport,
  type LineupSession,
  type LineupStep,
} from '../../lib/api'
import type { AppView } from '../../lib/useApps'
import { Badge } from '../ui/badge'
import { Button } from '../ui/button'
import { Select } from '../ui/select'
import { navigateTo } from '../perimeter/nav'
import { ActPanel } from './ActPanel'
import { CompareForm } from './CompareForm'
import { StrengthBadge } from './StrengthBadge'
import { Step } from '../screen/Step'
import { GroupedTable, RowPrimary, type GroupedRow, type RowGroup } from '../screen/GroupedTable'
import {
  STATUS_LABELS,
  SOURCE_LABELS,
  between,
  comparable,
  maskValue,
  providerName,
  readProblem,
  shortPath,
  stepWord,
  strengthSentence,
  suspectKind,
  suspectLabel,
  type LineupProblem,
} from './format'
import { dateTime } from '../perimeter/format'

const STEPS: LineupCaseStatus[] = ['open', 'notice_ready', 'notice_sent', 'resolved', 'dismissed']

/**
 * One case: what the comparison found, what proves it, and what to do. Every
 * block reads the stored report; nothing is inferred on this side.
 */
export function CaseView({
  app,
  caseId,
  status,
  autoRun = false,
  onBack,
  onDeleted,
}: {
  app: AppView
  caseId: number
  status: 'online' | 'connecting' | 'offline'
  /** A hand-off asked for a comparison; run it once when the case has none. */
  autoRun?: boolean
  onBack: () => void
  onDeleted: () => void
}) {
  const [detail, setDetail] = useState<LineupCaseDetail | null>(null)
  const [loading, setLoading] = useState(true)
  const [problem, setProblem] = useState<LineupProblem | null>(null)
  const [report, setReport] = useState<LineupReport | null>(null)
  const [reportProblem, setReportProblem] = useState<string | null>(null)
  const [reportLoading, setReportLoading] = useState(false)
  const [compareOpen, setCompareOpen] = useState(false)
  const [compareJudge, setCompareJudge] = useState(false)
  const [agentRunning, setAgentRunning] = useState(false)
  const [statusBusy, setStatusBusy] = useState(false)
  const [deleteBusy, setDeleteBusy] = useState(false)
  const [actionProblem, setActionProblem] = useState<string | null>(null)
  const [autoRunning, setAutoRunning] = useState(false)
  const [autoProblem, setAutoProblem] = useState<LineupProblem | null>(null)
  const seq = useRef(0)
  const autoStarted = useRef(false)
  const headingRef = useRef<HTMLHeadingElement>(null)
  const compareRef = useRef<HTMLDivElement>(null)

  const load = useCallback(
    async (quiet = false): Promise<LineupCaseDetail | null> => {
      const mine = ++seq.current
      if (!quiet) setLoading(true)
      try {
        const next = await api.lineupCase(caseId)
        if (mine !== seq.current) return null
        setDetail(next)
        setProblem(null)
        return next
      } catch (e) {
        if (mine !== seq.current) return null
        setProblem(readProblem(e))
        return null
      } finally {
        if (mine === seq.current) setLoading(false)
      }
    },
    [caseId],
  )

  // Opening a case is a new page: the name is where the keyboard starts.
  useEffect(() => {
    headingRef.current?.focus()
  }, [caseId, detail?.id])

  // Compare again opens the form above the case; bring it into view.
  useEffect(() => {
    if (compareOpen) compareRef.current?.scrollIntoView({ block: 'start', behavior: 'smooth' })
  }, [compareOpen])

  useEffect(() => {
    setDetail(null)
    setReport(null)
    setReportProblem(null)
    setCompareOpen(false)
    setAgentRunning(false)
    setActionProblem(null)
    void load()
  }, [load])

  // Nightscope's hand-off asks for a comparison: run it once, in this screen,
  // so the progress and any failure are shown where the user is looking.
  useEffect(() => {
    if (!autoRun || autoStarted.current || !detail) return
    if (detail.reports.length > 0) return
    const suspect = detail.suspect
    if (!suspect.url && !suspect.root && !suspect.repo) return
    autoStarted.current = true
    setAutoRunning(true)
    setAutoProblem(null)
    api
      .lineupRun({ appId: detail.appId ?? app.id, caseId: detail.id, suspect })
      .then(() => load(true))
      .catch((e) => setAutoProblem(readProblem(e)))
      .finally(() => setAutoRunning(false))
  }, [autoRun, detail, app.id, load])

  const latestReportId = detail
    ? [...detail.reports].sort((a, b) => b.created.localeCompare(a.created))[0]?.id
    : undefined

  useEffect(() => {
    if (!latestReportId) {
      setReport(null)
      setReportProblem(null)
      setReportLoading(false)
      return
    }
    let alive = true
    setReportProblem(null)
    setReportLoading(true)
    api
      .lineupReport(latestReportId)
      .then((next) => {
        if (alive) setReport(next)
      })
      .catch((e) => {
        if (!alive) return
        setReport(null)
        setReportProblem(readProblem(e).message)
      })
      .finally(() => {
        if (alive) setReportLoading(false)
      })
    return () => {
      alive = false
    }
  }, [latestReportId])

  // While the user's agent is working this case, its notes land here. Polling
  // stops with the screen, with the toggle, or after ten minutes.
  useEffect(() => {
    if (!agentRunning) return
    let polls = 0
    const id = window.setInterval(() => {
      polls++
      if (polls > 120) {
        setAgentRunning(false)
        return
      }
      void load(true)
    }, 5000)
    return () => window.clearInterval(id)
  }, [agentRunning, load])

  async function changeStatus(next: LineupCaseStatus) {
    if (!detail || statusBusy) return
    setStatusBusy(true)
    setActionProblem(null)
    try {
      await api.patchLineupCase(detail.id, { status: next })
      await load(true)
    } catch (e) {
      setActionProblem(readProblem(e).message)
    } finally {
      setStatusBusy(false)
    }
  }

  async function remove() {
    if (!detail || deleteBusy) return
    if (!window.confirm(`Delete this case and everything filed under it? This cannot be undone.`)) {
      return
    }
    setDeleteBusy(true)
    setActionProblem(null)
    try {
      await api.deleteLineupCase(detail.id)
      onDeleted()
    } catch (e) {
      setActionProblem(readProblem(e).message)
    } finally {
      setDeleteBusy(false)
    }
  }

  if (status !== 'online') {
    return (
      <section className="space-y-3">
        <BackButton onBack={onBack} />
        <p className="text-[13px] text-ash">The core is not running, so this case cannot be read.</p>
      </section>
    )
  }

  if (loading && !detail) {
    return (
      <section className="space-y-3" aria-busy>
        <BackButton onBack={onBack} />
        <p role="status" className="text-[13px] text-ash">
          Reading the case…
        </p>
      </section>
    )
  }

  if (problem || !detail) {
    return (
      <section className="space-y-3">
        <BackButton onBack={onBack} />
        <div role="alert" className="border border-ember/40 px-4 py-3">
          <p className="text-[13px] text-ember">{problem?.message ?? 'The case was not found.'}</p>
          {problem?.hint && <p className="mt-1 text-[12px] text-ash">{problem.hint}</p>}
          <Button variant="secondary" size="sm" className="mt-3" onClick={() => void load()}>
            Try again
          </Button>
        </div>
      </section>
    )
  }

  const newest = report
  const strength = newest?.verdict.strength ?? detail.strength
  const title = detail.title || suspectLabel(detail.suspect)

  return (
    <section className="flex flex-col gap-6 md:gap-10" aria-labelledby="lineup-case-title">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <BackButton onBack={onBack} />
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <h2
              ref={headingRef}
              tabIndex={-1}
              id="lineup-case-title"
              className="min-w-0 truncate text-[18px] font-semibold text-ivory outline-none"
            >
              {title}
            </h2>
            <StrengthBadge strength={strength} />
            {newest?.legacy && <Badge tone="ash">older build</Badge>}
          </div>
          <p className="mt-1 text-[11px] text-ash">
            {suspectKind(detail.suspect)} · {SOURCE_LABELS[detail.source] ?? detail.source}
            {detail.sourceRef ? ` · ${detail.sourceRef}` : ''}
            {detail.host ? ` · hosted by ${providerName(detail.host)}` : ''}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className="flex items-center gap-2">
            <span className="text-[12px] text-ash">Status</span>
            <Select<LineupCaseStatus>
              value={detail.status}
              onChange={(next) => void changeStatus(next)}
              options={STEPS.map((s) => ({ value: s, label: STATUS_LABELS[s] }))}
              aria-label="Case status"
              size="sm"
              disabled={statusBusy}
              className="w-40"
            />
          </div>
          <Button
            variant="danger"
            size="sm"
            loading={deleteBusy}
            disabled={deleteBusy}
            onClick={() => void remove()}
          >
            Delete
          </Button>
        </div>
      </div>

      {autoRunning && (
        <p role="status" className="text-[12px] text-ash">
          Comparing the copy Nightscope found. This can take a minute; the case fills in when it
          finishes.
        </p>
      )}
      {autoProblem && (
        <div role="alert" className="border border-ember/40 px-3 py-2">
          <p className="text-[12px] text-ember">{autoProblem.message}</p>
          {autoProblem.hint && (
            <p className="mt-1 text-[11px] leading-snug text-ash">
              {autoProblem.hint} Compare it again below.
            </p>
          )}
        </div>
      )}

      {actionProblem && (
        <p role="alert" className="text-[12px] text-ember">
          {actionProblem}
        </p>
      )}

      {reportProblem && (
        <p role="alert" className="text-[12px] leading-relaxed text-ember">
          {reportProblem}
        </p>
      )}

      {!newest && reportLoading ? (
        <p role="status" className="text-[13px] text-ash">
          Reading the comparison…
        </p>
      ) : !newest ? (
        <Step
          id="lineup-case"
          step={1}
          title="Compare a suspect"
          description={
            reportProblem
              ? 'The comparison could not be read. Compare again below; the case keeps whatever was already filed.'
              : detail.suspect.url || detail.suspect.root || detail.suspect.repo
                ? 'Run the comparison to see what their copy carries.'
                : 'This case came from a Perimeter session. Enter where their copy is, and Lineup will compare it.'
          }
        >
          <CompareForm
            app={app}
            caseId={detail.id}
            initialSuspect={detail.suspect}
            onRan={async () => {
              await load(true)
              setCompareOpen(false)
            }}
          />
        </Step>
      ) : (
        <>
          <Step
            id="lineup-case"
            step={1}
            title="Verdict"
            description="What the comparison found, and what would make it stronger."
          >
            <Verdict
              report={newest}
              onRun={(judge) => {
                setCompareJudge(judge)
                setCompareOpen(true)
              }}
            />
            {compareOpen && (
              <div ref={compareRef} className="mt-5 border-t border-seam/60 pt-5">
                <p className="mb-3 text-[12px] font-medium text-ash">Compare again</p>
                <CompareForm
                  app={app}
                  caseId={detail.id}
                  initialSuspect={detail.suspect}
                  defaultAi={compareJudge}
                  onRan={async () => {
                    await load(true)
                    setCompareOpen(false)
                    setCompareJudge(false)
                  }}
                />
              </div>
            )}
          </Step>

          <Step
            id="lineup-case"
            step={2}
            title="Proof"
            description="The timeline, the marks in their copy, and the screens side by side."
          >
            <div className="flex flex-col gap-6">
              <Timeline report={newest} onOpenPerimeter={() => navigateTo('live', 'perimeter')} />
              <Marks report={newest} onOpenPerimeter={() => navigateTo('live', 'perimeter')} />
              <Screens report={newest} />
              <Judge
                report={newest}
                onRun={() => {
                  setCompareJudge(true)
                  setCompareOpen(true)
                }}
              />
              <Coverage coverage={newest.coverage} legacy={newest.legacy} />
            </div>
          </Step>

          <Step
            id="lineup-case"
            step={3}
            title="Act"
            description="Find the host, pick a channel, and draft the notice, or hand the case to your agent."
          >
            <ActPanel
              appId={app.id}
              detail={detail}
              report={newest}
              reload={() => load(true)}
              onCompareAgain={() => {
                setCompareJudge(false)
                setCompareOpen(true)
              }}
              onAgentRunning={() => setAgentRunning(true)}
            />
            <Notes detail={detail} agentRunning={agentRunning} onStop={() => setAgentRunning(false)} />
          </Step>
        </>
      )}
    </section>
  )
}

function BackButton({ onBack }: { onBack: () => void }) {
  return (
    <Button variant="ghost" size="sm" className="-ml-2" onClick={onBack}>
      <ArrowLeft aria-hidden className="size-4" strokeWidth={1.5} />
      All cases
    </Button>
  )
}

/** Strength, one sentence, the reasons, and the next actions as buttons. */
function Verdict({ report, onRun }: { report: LineupReport; onRun: (judge: boolean) => void }) {
  const strength = report.verdict.strength
  const why = report.verdict.why ?? []
  const next = report.verdict.next ?? []
  const sentence = why[0] ?? report.verdict.summary?.trim() ?? strengthSentence(strength)

  /** The core names the next step in words; the screen binds it to its own action. */
  function act(text: string) {
    if (/witness|authorship|snapshot/i.test(text)) {
      navigateTo('copies', 'witness')
      return
    }
    if (/perimeter/i.test(text)) {
      navigateTo('live', 'perimeter')
      return
    }
    if (/tripwire|record mark|mark/i.test(text)) {
      navigateTo('fortify', 'tripwire')
      return
    }
    onRun(/judge/i.test(text))
  }

  return (
    <section aria-labelledby="lineup-verdict">
      <div className="flex flex-wrap items-center gap-3">
        <h3 id="lineup-verdict" className="text-[12px] font-medium text-ash">
          What the evidence says
        </h3>
        <StrengthBadge strength={strength} />
      </div>
      <p className="mt-3 text-[15px] leading-snug text-ivory">{sentence}</p>
      {why.length > 1 && (
        <ul className="mt-2 max-w-[62ch] list-inside list-disc space-y-1 text-[12px] leading-relaxed text-ash">
          {why.slice(1).map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      )}
      {next.length > 0 && (
        <div className="mt-5 border-t border-seam/60 pt-4">
          <p className="text-[12px] font-medium text-ash">What would raise it</p>
          <div className="mt-1.5 flex flex-wrap gap-2">
            {next.slice(0, 4).map((line) => (
              <Button key={line} variant="secondary" size="sm" onClick={() => act(line)}>
                {line}
              </Button>
            ))}
          </div>
        </div>
      )}
    </section>
  )
}

/**
 * A Witness snapshot only speaks for a comparison that came after it. The core
 * should already omit a later one; this keeps the screen and the pack agreeing.
 */
function precedes(created: string, report: LineupReport): boolean {
  const at = new Date(created).getTime()
  const compared = new Date(report.inputs?.startedAt || report.created).getTime()
  return Number.isFinite(at) && Number.isFinite(compared) && at <= compared
}

/**
 * The order a person tells the story in: your snapshot, the visitor who took
 * the data, the mark in their copy, then this comparison.
 */
function Timeline({
  report,
  onOpenPerimeter,
}: {
  report: LineupReport
  onOpenPerimeter: () => void
}) {
  const session = report.tripwire.sessions?.[0]
  const first = session?.client?.firstSeen || session?.firstSeen
  const snapshot =
    report.witness && precedes(report.witness.created, report) ? report.witness : null
  const gap = snapshot && first ? between(snapshot.created, first) : ''

  return (
    <div>
      <p className="text-[12px] font-medium text-ash">Proof timeline</p>
      <ol className="mt-2 space-y-2 text-[12px] leading-snug text-ash">
        <li>
          <span className="text-ivory">Your snapshot</span> ·{' '}
          {snapshot ? (
            <button
              type="button"
              className="underline decoration-seam underline-offset-2 hover:text-ivory"
              onClick={() => navigateTo('copies', 'witness')}
            >
              {dateTime(snapshot.created)} in Witness
            </button>
          ) : (
            'none before this comparison'
          )}
        </li>
        <li>
          <span className="text-ivory">Visitor took data</span> ·{' '}
          {session ? (
            <>
              session <span className="font-mono text-ivory">{session.session}</span>
              {session.client?.records !== undefined && ` · ${session.client.records} records`}
              {first && ` · ${dateTime(first)}`}
              {' · '}
              <button
                type="button"
                className="underline decoration-seam underline-offset-2 hover:text-ivory"
                onClick={onOpenPerimeter}
              >
                Perimeter
              </button>
            </>
          ) : (
            'no session matched'
          )}
        </li>
        <li>
          <span className="text-ivory">Marks in their copy</span> ·{' '}
          {report.tripwire.hits.length > 0
            ? `${report.tripwire.hits.length} found`
            : 'none found'}
        </li>
        <li>
          <span className="text-ivory">This comparison</span> · {dateTime(report.created)}
        </li>
      </ol>
      {gap && first && snapshot && (
        <p className="mt-2 text-[11px] text-ash">
          The snapshot predates the copy by {gap}.
        </p>
      )}
      {!snapshot && (
        <p className="mt-2 text-[11px] leading-snug text-ash">
          No Witness snapshot precedes this comparison. A mark still proves the data came from you,
          but not the date.
        </p>
      )}
    </div>
  )
}

/**
 * What an empty marks list may and may not say. "Nothing carries your value"
 * needs marks that were searched and copy bytes that were actually read;
 * anything less says what was not checked instead.
 */
function NoMarks({ report }: { report: LineupReport }) {
  const marks = report.searched?.marks ?? 0
  const steps = report.steps ?? []
  const files = report.tripwire.scannedFiles
  // Older builds stored hits but not what they read, so their silence cannot
  // be read as "their copy is clean".
  if (report.legacy || !report.searched) {
    return (
      <>
        This comparison was stored by an older build, which did not record what it searched, so it
        cannot say their copy is clean.
      </>
    )
  }
  if (typeof files !== 'number') {
    return (
      <>
        This core did not record how much of their copy it read, so this cannot say their copy is
        clean.
      </>
    )
  }
  if (files === 0) {
    return (
      <>
        Their copy’s bytes could not be read, so this does not say their copy is clean — only that
        nothing was checked.
      </>
    )
  }
  if (report.verdict.strength === 'not_looked_for') {
    const unchecked: string[] = []
    if (marks === 0) unchecked.push('there were no marks to search for')
    if (steps.length === 0) unchecked.push('no screens were captured')
    else if (!steps.some(comparable)) unchecked.push('no screen could be captured on both sides')
    return (
      <>
        Nothing in their copy was checked
        {unchecked.length > 0 ? `: ${unchecked.join(', and ')}` : ''}. That is not a clean result,
        only an unchecked one.
      </>
    )
  }
  if (marks === 0) {
    return (
      <>
        No mark was searched, so this cannot say whether their copy carries your values. Add record
        marks in Tripwire and compare again.
      </>
    )
  }
  return (
    <>
      Searched {marks} {marks === 1 ? 'mark' : 'marks'} from your app; nothing in their copy carries
      a value only you served.
    </>
  )
}

/** Marks with the middle hidden, and the bytes around them behind a disclosure. */
function Marks({ report, onOpenPerimeter }: { report: LineupReport; onOpenPerimeter: () => void }) {
  const hits = report.tripwire.hits ?? []
  const sessions = report.tripwire.sessions ?? []
  const candidates = report.tripwire.candidates ?? []
  const searched = report.searched
  const sessionGroups: RowGroup[] = [
    { key: 'matched', label: 'Matched sessions', rows: sessions.map((s) => sessionRow(s, onOpenPerimeter)) },
    {
      key: 'possible',
      label: `Possible sessions · ${candidates.length}`,
      rows: candidates.map((s) => sessionRow(s, onOpenPerimeter)),
    },
  ].filter((group) => group.rows.length > 0)

  return (
    <div>
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <p className="text-[12px] font-medium text-ash">Marks found · {hits.length}</p>
        {searched && !report.legacy && (
          <span className="text-[11px] text-ash">
            searched {searched.marks} {searched.marks === 1 ? 'mark' : 'marks'} ({searched.strong}{' '}
            strong)
          </span>
        )}
      </div>

      {hits.length === 0 ? (
        <p className="mt-2 text-[12px] leading-relaxed text-ash">
          {sessions.length > 0 ? (
            <>
              No mark found. The ledger matched {sessions.length} session
              {sessions.length === 1 ? '' : 's'} on record shape alone — that suggests your data,
              but names no mark.
            </>
          ) : (
            <NoMarks report={report} />
          )}
        </p>
      ) : (
        <GroupedTable
          caption="Marks found in their copy"
          columns={['Mark', 'Where', 'Strength']}
          className="mt-2"
          groups={[
            {
              key: 'hits',
              label: 'In their copy',
              rows: hits.map((hit, i) => ({
                key: `${hit.where}-${hit.canary}-${i}`,
                primary: <RowPrimary value={maskValue(hit.canary)} sub={hit.kind} />,
                detail: (
                  <>
                    <span className="block truncate text-[11px] text-ash" title={hit.where}>
                      {shortPath(hit.where, 64)}
                    </span>
                    {hit.excerpt && (
                      <details className="mt-1">
                        <summary className="cursor-pointer text-[11px] text-ash hover:text-ivory">
                          Show the surrounding text
                        </summary>
                        <pre className="scroll-thin mt-1 max-h-40 overflow-auto whitespace-pre-wrap border border-seam/60 bg-void/60 p-2 font-mono text-[11px] leading-relaxed text-ash">
                          {hit.excerpt}
                        </pre>
                        {hit.sha256 && (
                          <p className="mt-1 font-mono text-[10px] text-ash">sha256 {hit.sha256}</p>
                        )}
                      </details>
                    )}
                  </>
                ),
                status: <Badge tone={hit.strong ? 'ember' : 'ash'}>{hit.strong ? 'strong' : 'weak'}</Badge>,
              })),
            },
          ]}
        />
      )}

      {sessionGroups.length > 0 && (
        <div className="mt-3">
          {candidates.length > 0 && (
            <p className="mb-2 text-[11px] text-ash">
              Ambiguous: a mark or record shape that suggests a session, not proof.
            </p>
          )}
          <GroupedTable
            caption="Sessions matched to your data"
            columns={['Session', 'Client', 'Evidence']}
            groups={sessionGroups}
          />
        </div>
      )}

      {(report.tripwire.skipped?.length ?? 0) > 0 && (
        <p className="mt-3 text-[11px] leading-snug text-ash">
          Skipped {report.tripwire.skipped?.length} file(s) too large or unreadable:{' '}
          {report.tripwire.skipped?.slice(0, 3).join(', ')}
          {(report.tripwire.skipped?.length ?? 0) > 3 ? '…' : ''}
        </p>
      )}

      {(searched?.ledgers?.length ?? 0) > 0 && (
        <details className="mt-3">
          <summary className="cursor-pointer text-[11px] text-ash hover:text-ivory">
            Perimeter ledgers read · {searched?.ledgers?.length}
          </summary>
          <ul className="mt-1 space-y-1 font-mono text-[11px] text-ash">
            {searched?.ledgers?.map((l) => (
              <li key={l.path}>
                {shortPath(l.path, 64)} · {l.lines} lines
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  )
}

/** One matched or possible session: its client facts and the evidence that linked it. */
function sessionRow(session: LineupSession, onOpen: () => void): GroupedRow {
  const client = [
    session.client?.uaLabel,
    session.client?.records !== undefined ? `${session.client.records} records` : undefined,
  ]
  return {
    key: session.session,
    primary: (
      <button
        type="button"
        onClick={onOpen}
        className="font-mono text-ivory underline decoration-seam underline-offset-2 hover:text-gold"
      >
        {session.session}
      </button>
    ),
    detail: client.filter(Boolean).join(' · '),
    status: (session.evidence?.length ?? 0) > 0 ? session.evidence.join(' · ') : undefined,
  }
}

/** A screenshot with a real missing-file state instead of a broken image. */
function Shot({ reportId, name, label }: { reportId: number; name: string; label: string }) {
  const [failed, setFailed] = useState(false)
  if (!name) {
    return (
      <div className="flex h-28 items-center justify-center border border-dashed border-seam px-2 text-center text-[11px] text-ash">
        No screenshot on this side
      </div>
    )
  }
  if (failed) {
    return (
      <div className="flex h-28 items-center justify-center border border-dashed border-seam px-2 text-center text-[11px] text-ash">
        The screenshot is no longer on this machine
      </div>
    )
  }
  return (
    <img
      src={api.lineupShotURL(reportId, name)}
      alt={`${label} screen of ${name}`}
      loading="lazy"
      onError={() => setFailed(true)}
      className="h-28 w-full border border-seam/60 object-cover object-top"
    />
  )
}

/** One line per screen pair; the images and the number are behind Details. */
function Screens({ report }: { report: LineupReport }) {
  const steps = report.steps ?? []
  if (steps.length === 0) {
    return (
      <div>
        <p className="text-[12px] font-medium text-ash">Screens</p>
        <p className="mt-2 text-[12px] text-ash">
          Screens were not compared: this run had no address to capture.
        </p>
      </div>
    )
  }

  const compared = steps.filter(comparable).length
  return (
    <div>
      <p className="text-[12px] font-medium text-ash">
        Screens · {compared} of {steps.length} compared
      </p>
      <ul className="mt-2 divide-y divide-seam/50">
        {steps.map((step) => (
          <ScreenRow key={step.name} step={step} reportId={report.id} />
        ))}
      </ul>
      <p className="mt-2 text-[11px] text-ash">
        Screenshot distance: 0 identical · 32 unrelated. Details shows the number and the two
        screenshots.
      </p>
    </div>
  )
}

function ScreenRow({ step, reportId }: { step: LineupStep; reportId: number }) {
  const { word, tone } = stepWord(step)
  return (
    <li className="py-2">
      <details>
        <summary className="flex cursor-pointer flex-wrap items-center gap-x-3 gap-y-1 text-[12px]">
          <span className="min-w-0 flex-1 truncate text-ivory">{step.name}</span>
          <Badge tone={tone}>{word}</Badge>
        </summary>
        <div className="mt-2 grid grid-cols-2 gap-2">
          <div>
            <p className="mb-1 text-[12px] text-ash">Yours</p>
            <Shot reportId={reportId} name={step.originalShot} label={step.name} />
          </div>
          <div>
            <p className="mb-1 text-[12px] text-ash">Theirs</p>
            <Shot reportId={reportId} name={step.suspectShot} label={step.name} />
          </div>
        </div>
        <p className="mt-1.5 text-[11px] text-ash">
          {step.status === 'capture_error'
            ? `Capture failed${step.error ? `: ${step.error}` : ''}`
            : step.status === 'missing_control'
              ? 'Their page did not have this screen’s control.'
              : `Distance ${step.phashDistance}${step.httpStatus ? ` · HTTP ${step.httpStatus}` : ''}`}
          {step.at ? ` · ${dateTime(step.at)}` : ''}
        </p>
      </details>
    </li>
  )
}

/** The judge's claims, with the areas it cited. */
function Judge({ report, onRun }: { report: LineupReport; onRun: () => void }) {
  const stage = report.stage2
  const claims = stage?.claims ?? []
  return (
    <details className="mt-5 border-t border-seam/60 pt-4">
      <summary className="flex cursor-pointer flex-wrap items-baseline justify-between gap-2 text-[12px] font-medium text-ash hover:text-ivory">
        AI judge
        {stage && (
          <span className="text-[11px] font-normal text-ash">
            {stage.model} · {stage.runs} runs
          </span>
        )}
      </summary>
      {!stage ? (
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <p className="text-[12px] text-ash">
            The judge did not run on this comparison.
          </p>
          <Button variant="secondary" size="sm" onClick={onRun}>
            Compare again with the judge
          </Button>
        </div>
      ) : stage.error ? (
        <p className="mt-2 text-[12px] leading-relaxed text-ash">
          The judge failed: {stage.error}. The comparison above is unaffected.
        </p>
      ) : claims.length === 0 ? (
        <p className="mt-2 text-[12px] text-ash">
          The judge found no shared area it could cite on their side.
        </p>
      ) : (
        <ul className="mt-2 space-y-2">
          {claims.map((claim, i) => (
            <ClaimRow key={`${claim.step}-${claim.area}-${i}`} claim={claim} />
          ))}
        </ul>
      )}
      {stage && stage.dropped > 0 && (
        <p className="mt-2 text-[11px] text-ash">
          {stage.dropped} claim(s) were dropped: the judge could not cite them on their side, or its
          two runs did not agree.
        </p>
      )}
    </details>
  )
}

function ClaimRow({ claim }: { claim: LineupClaim }) {
  return (
    <li className="border-t border-seam/40 pt-2 first:border-0 first:pt-0">
      <div className="flex flex-wrap items-center gap-2 text-[12px]">
        <span className="text-ivory">{claim.step}</span>
        <span className="text-ash">·</span>
        <span className="text-ash">{claim.area}</span>
        <Badge tone={claim.protectability === 'expression' ? 'gold' : 'ash'}>
          {claim.protectability}
        </Badge>
      </div>
      <p className="mt-1 max-w-[70ch] text-[12px] leading-relaxed text-ash">{claim.rationale}</p>
      {(claim.evidence_nodes ?? []).length > 0 && (
        <p className="mt-1 truncate font-mono text-[10px] text-ash" title={claim.evidence_nodes.join(', ')}>
          cited: {(claim.evidence_nodes ?? []).slice(0, 4).join(', ')}
          {(claim.evidence_nodes ?? []).length > 4 ? '…' : ''}
        </p>
      )}
    </li>
  )
}

/** What was and was not checked. */
function Coverage({ coverage, legacy }: { coverage?: LineupCoverage; legacy?: boolean }) {
  const notes = coverage?.notes ?? []
  const groups: [string, string[]][] = [
    ['Fetched', coverage?.fetched ?? []],
    ['Skipped', coverage?.skipped ?? []],
    ['Truncated', coverage?.truncated ?? []],
    ['Blocked origins', coverage?.blockedOrigins ?? []],
    ['Notes', notes],
  ]
  const anything = groups.some(([, list]) => list.length > 0)

  return (
    <details className="mt-5 border-t border-seam/60 pt-4">
      <summary className="cursor-pointer text-[12px] font-medium text-ash hover:text-ivory">
        Coverage
      </summary>
      {legacy && (
        <p className="mt-2 text-[12px] leading-relaxed text-ash">
          This comparison was stored by an older build. Its strength comes from the marks and
          sessions it recorded, never from the similarity number.
        </p>
      )}
      {!anything ? (
        <p className="mt-2 text-[12px] text-ash">
          {legacy
            ? 'That build stored no coverage.'
            : 'The core did not report coverage for this comparison.'}
        </p>
      ) : (
        <div className="mt-2 space-y-2">
          {groups.map(([label, list]) =>
            list.length === 0 ? null : (
              <div key={label}>
                <p className="text-[11px] text-ivory">{label}</p>
                <ul className="mt-0.5 max-h-32 overflow-y-auto text-[11px] leading-snug text-ash">
                  {list.map((entry, i) => (
                    <li key={`${label}-${i}`} className="truncate" title={entry}>
                      {shortPath(entry, 90)}
                    </li>
                  ))}
                </ul>
              </div>
            ),
          )}
        </div>
      )}
    </details>
  )
}

/** Notes from the user, their agent and Sentinel, newest last. */
function Notes({
  detail,
  agentRunning,
  onStop,
}: {
  detail: LineupCaseDetail
  agentRunning: boolean
  onStop: () => void
}) {
  return (
    <div className="mt-5 border-t border-seam/60 pt-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-[12px] font-medium text-ash">
          Notes
        </h3>
        {agentRunning && (
          <button
            type="button"
            className="text-[11px] text-ash underline decoration-seam underline-offset-2 hover:text-ivory"
            onClick={onStop}
          >
            Stop watching for your agent’s notes
          </button>
        )}
      </div>
      {detail.notes.length === 0 ? (
        <p className="mt-2 text-[12px] text-ash">
          No notes yet.{' '}
          {agentRunning
            ? 'Your agent’s findings appear here while it works.'
            : 'Work the case with your agent and its findings land here.'}
        </p>
      ) : (
        <ol className="mt-2 space-y-2">
          {detail.notes.map((n) => (
            <li key={n.id} className="text-[12px] leading-relaxed">
              <span className="text-[12px] text-ash">
                {n.author === 'agent' ? 'your agent' : n.author} · {dateTime(n.at)}
              </span>
              <p className="text-ash">{n.text}</p>
            </li>
          ))}
        </ol>
      )}
    </div>
  )
}
