import { useMemo, useState } from 'react'
import type {
  VantageCoverageRow,
  VantageEvidence,
  VantageFixPlan,
  VantageLeadRow,
  VantageLedgerRow,
  VantagePlanStep,
  VantageTeamMember,
  VantageTelemetry,
} from '../lib/api'
import { Badge } from './ui/badge'
import { Card, CardBody, CardHeader, CardTitle } from './ui/card'
import { cn } from '../lib/utils'

// The team strip: who worked, what they closed, and what they spent.
//
// A run with five anonymous handles is a scanner. This is the panel that makes it
// a team: each operator's name, the one job it does, the leads it filed and closed,
// and its share of the budget. Colour is never the only signal: the outcome word
// ("worked", "idle", "blocked") says it too.

const outcomeTone: Record<VantageTelemetry['outcome'], string> = {
  worked: 'border-gold/50 text-gold',
  idle: 'border-seam text-ash',
  blocked: 'border-ember/60 text-ember',
}

const outcomeLabel: Record<VantageTelemetry['outcome'], string> = {
  worked: 'worked',
  idle: 'idle',
  blocked: 'out of budget',
}

/** The share of an operator's budget it spent, as a bar. */
function SpendBar({ spent, budget }: { spent: number; budget: number }) {
  const pct = budget > 0 ? Math.min(100, Math.round((spent / budget) * 100)) : 0
  return (
    <div className="mt-1.5 flex items-center gap-2" aria-hidden="true">
      <div className="h-1 w-full max-w-24 bg-seam/60">
        <div
          className={cn('h-full', pct >= 100 ? 'bg-ember/70' : 'bg-gold/70')}
          style={{ width: `${pct}%` }}
        />
      </div>
      <span className="shrink-0 text-[10px] tabular-nums text-ash">
        {spent}/{budget}
      </span>
    </div>
  )
}

export function TeamStrip({
  team,
  roster,
}: {
  team: VantageTelemetry[] | undefined
  roster: VantageTeamMember[] | undefined
}) {
  if (!team || team.length === 0) return null
  const byHandle = new Map((roster ?? []).map((m) => [m.handle, m]))
  const worked = team.filter((t) => t.outcome === 'worked').length
  const blocked = team.filter((t) => t.outcome === 'blocked').length

  return (
    <Card>
      <CardHeader>
        <CardTitle>Red team</CardTitle>
        <span className="text-xs text-ash">
          {worked} worked{blocked > 0 ? `, ${blocked} out of budget` : ''}
        </span>
      </CardHeader>
      <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
        {team.map((t) => {
          const member = byHandle.get(t.handle)
          return (
            <div
              key={t.handle}
              className={cn(
                'border px-3 py-2.5',
                t.outcome === 'blocked' ? 'border-ember/40' : 'border-seam',
              )}
            >
              <div className="flex items-baseline justify-between gap-2">
                <p className="text-sm font-medium text-ivory">{t.name}</p>
                <span
                  className={cn(
                    'shrink-0 rounded-full border px-2 py-0.5 text-[10px]',
                    outcomeTone[t.outcome],
                  )}
                >
                  {outcomeLabel[t.outcome]}
                </span>
              </div>
              <p className="text-[11px] uppercase tracking-widest text-ash">{t.role}</p>
              {member?.does && (
                <p className="mt-1 text-[11px] leading-snug text-ash">{member.does}</p>
              )}
              <p className="mt-1.5 text-[11px] tabular-nums text-ash">
                {t.filed} filed · {t.closed} closed
                {t.proven > 0 ? ` · ${t.proven} reported` : ''}
              </p>
              <SpendBar spent={t.spent} budget={t.budget} />
            </div>
          )
        })}
      </div>
    </Card>
  )
}

// The coverage ledger: what the run reached, exercised and skipped.
//
// A clean report and a run that never got inside should not look the same. This is
// the panel that tells them apart: every route reached, every form exercised, and
// every check that was skipped with the reason.

const coverageTone: Record<string, string> = {
  reached: 'text-ash',
  declared: 'text-gold',
  exercised: 'text-ivory',
  discovered: 'text-gold',
  denied: 'text-ember',
  skipped: 'text-ash',
  unreachable: 'text-ash',
}

export function CoveragePanel({ coverage }: { coverage: VantageCoverageRow[] | undefined }) {
  const [open, setOpen] = useState(false)
  const grouped = useMemo(() => {
    const map = new Map<string, VantageCoverageRow[]>()
    for (const row of coverage ?? []) {
      const list = map.get(row.kind) ?? []
      list.push(row)
      map.set(row.kind, list)
    }
    return [...map.entries()].sort(([a], [b]) => a.localeCompare(b))
  }, [coverage])

  if (!coverage || coverage.length === 0) return null
  const total = coverage.length
  const denied = coverage.filter((c) => c.state === 'denied' || c.state === 'skipped').length

  return (
    <Card>
      <CardHeader>
        <CardTitle>Coverage</CardTitle>
        <button
          type="button"
          className="text-xs text-ash underline-offset-2 hover:text-ivory hover:underline"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
        >
          {open ? 'Hide' : 'Show'} all {total}
        </button>
      </CardHeader>
      <CardBody className="mt-1">
        <p className="text-xs text-ash">
          {total} item{total === 1 ? '' : 's'} tracked
          {denied > 0 ? ` · ${denied} skipped or refused` : ''}. A clean report from a run that never
          got inside is not the same as a clean app.
        </p>
      </CardBody>
      {open && (
        <div className="mt-3 max-h-72 space-y-3 overflow-y-auto border-t border-seam pt-3">
          {grouped.map(([kind, rows]) => (
            <div key={kind}>
              <p className="text-[11px] uppercase tracking-widest text-ash">{kind}</p>
              <ul className="mt-1 space-y-0.5">
                {rows.slice(0, 40).map((r, i) => (
                  <li key={i} className="flex gap-2 text-[11px]">
                    <span className={cn('shrink-0 tabular-nums', coverageTone[r.state] ?? 'text-ash')}>
                      {r.state}
                    </span>
                    {r.detail && <span className="break-all text-ash">{r.detail}</span>}
                  </li>
                ))}
                {rows.length > 40 && (
                  <li className="text-[11px] text-ash">… and {rows.length - 40} more</li>
                )}
              </ul>
            </div>
          ))}
        </div>
      )}
    </Card>
  )
}

// The leads panel: every hypothesis the run filed, its owner, and why it closed.
//
// The most useful row is the one that says "budget_exhausted": it is the difference
// between "the app is clean" and "we stopped looking". An unfinished lead is shown,
// not hidden, because leaving it out is how a run looks complete when it is not.

const leadTone: Record<string, string> = {
  reported: 'text-gold',
  no_issue: 'text-ash',
  ruled_out: 'text-ash',
  budget_exhausted: 'text-ember',
  unfinished: 'text-ember',
}

export function LeadsPanel({
  leads,
  roster,
}: {
  leads: VantageLeadRow[] | undefined
  roster: VantageTeamMember[] | undefined
}) {
  const [open, setOpen] = useState(false)
  if (!leads || leads.length === 0) return null
  const nameOf = new Map((roster ?? []).map((m) => [m.handle, m.name]))
  const unfinished = leads.filter((l) => l.status === 'unfinished').length
  const exhausted = leads.filter((l) => l.status === 'budget_exhausted').length
  const shown = open ? leads : leads.filter((l) => l.status !== 'no_issue').slice(0, 6)

  return (
    <Card>
      <CardHeader>
        <CardTitle>What the team tested</CardTitle>
        <button
          type="button"
          className="text-xs text-ash underline-offset-2 hover:text-ivory hover:underline"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
        >
          {open ? 'Only findings' : `All ${leads.length}`}
        </button>
      </CardHeader>
      {unfinished > 0 || exhausted > 0 ? (
        <p className="mt-1 text-xs text-ember">
          {unfinished > 0 && `${unfinished} lead${unfinished === 1 ? '' : 's'} never ran`}
          {unfinished > 0 && exhausted > 0 && ' · '}
          {exhausted > 0 && `${exhausted} ran out of budget`}. The app was not fully tested.
        </p>
      ) : (
        <p className="mt-1 text-xs text-ash">
          Every lead closed: nothing was left untested.
        </p>
      )}
      <ul className="mt-3 space-y-1.5 border-t border-seam pt-3">
        {shown.map((l) => (
          <li key={l.id} className="flex flex-wrap items-baseline gap-2 text-[11px]">
            <span className={cn('shrink-0 uppercase tracking-wide', leadTone[l.status] ?? 'text-ash')}>
              {l.status.replace(/_/g, ' ')}
            </span>
            <span className="text-ivory/85">{l.title}</span>
            <span className="text-ash">— {nameOf.get(l.operator) ?? l.operator}</span>
            {l.reason && l.reason !== 'the check found nothing to report' && (
              <span className="text-ash">· {l.reason}</span>
            )}
          </li>
        ))}
        {!open && leads.length > shown.length && (
          <li className="text-[11px] text-ash">… and {leads.length - shown.length} more</li>
        )}
      </ul>
    </Card>
  )
}

// The plan: the ordered, machine-readable remediation the report carries.
//
// This is the half a coding agent executes. Each step names the findings it closes,
// whether it is a mechanical edit, and how to verify it worked. A step that is not
// mechanical says so: an auto-fixer that treats an ownership check like a header
// edit is how an app breaks.

const tierTone: Record<string, string> = {
  confirmed: 'border-gold/50 text-gold',
  likely: 'border-seam text-ash',
}

export function PlanPanel({ plan }: { plan: VantageFixPlan | undefined }) {
  const [open, setOpen] = useState(true)
  if (!plan || plan.steps.length === 0) return null

  return (
    <Card>
      <CardHeader>
        <CardTitle>Fix plan</CardTitle>
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone="gold">{plan.confirmed} confirmed</Badge>
          {plan.likely > 0 && <Badge tone="ash">{plan.likely} likely</Badge>}
          <Badge tone="verdigris">{plan.mechanical} mechanical</Badge>
        </div>
      </CardHeader>
      <CardBody className="mt-1">
        <p className="text-xs text-ash">
          {plan.steps.length} step{plan.steps.length === 1 ? '' : 's'}, worst risk first. A
          mechanical step is one a script can make; the rest need a decision about the app.
        </p>
        {plan.notPlanned > 0 && (
          <p className="mt-1 text-xs text-ember">
            {plan.notPlanned} finding{plan.notPlanned === 1 ? '' : 's'} left out of the plan:{' '}
            {plan.why}
          </p>
        )}
      </CardBody>
      <button
        type="button"
        className="mt-2 text-xs text-ash underline-offset-2 hover:text-ivory hover:underline"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
      >
        {open ? 'Hide steps' : `Show ${plan.steps.length} steps`}
      </button>
      {open && (
        <ol className="mt-3 space-y-3 border-t border-seam pt-3">
          {plan.steps.map((s) => (
            <PlanStepRow key={s.rank} step={s} />
          ))}
        </ol>
      )}
    </Card>
  )
}

function PlanStepRow({ step }: { step: VantagePlanStep }) {
  return (
    <li className="border-l-2 border-seam pl-3">
      <div className="flex flex-wrap items-baseline gap-2">
        <span className="text-[11px] tabular-nums text-ash">{step.rank}.</span>
        <p className="text-sm font-medium text-ivory">{step.title}</p>
        <span
          className={cn(
            'rounded-full border px-2 py-0.5 text-[10px]',
            tierTone[step.tier] ?? 'border-seam text-ash',
          )}
        >
          {step.tier}
        </span>
        <span className="rounded-full border border-seam px-2 py-0.5 text-[10px] text-ash">
          {step.severity}
        </span>
        {step.mechanical ? (
          <span className="rounded-full border border-verdigris/40 px-2 py-0.5 text-[10px] text-verdigris">
            script can do this
          </span>
        ) : (
          <span className="rounded-full border border-seam px-2 py-0.5 text-[10px] text-ash">
            needs a decision
          </span>
        )}
      </div>
      <p className="mt-1 break-words text-xs leading-relaxed text-ash">{step.action}</p>
      <p className="mt-1 text-[11px] text-ash">
        <span className="uppercase tracking-widest">Verify: </span>
        {step.verify}
      </p>
      <p className="mt-1 text-[11px] text-ash">
        Closes {step.closes.join(', ')}
        {step.where ? ` · ${step.where}` : ''}
      </p>
    </li>
  )
}

// The evidence panel: the two exchanges whose difference proved the finding, and
// the one command that reproduces it. A finding without this is a claim.

export function EvidencePanel({ evidence }: { evidence: VantageEvidence | undefined }) {
  const [showReplay, setShowReplay] = useState(false)
  if (!evidence || (!evidence.delta && !evidence.baseline && !evidence.payload)) return null

  return (
    <div className="mt-3 border-t border-seam pt-3">
      <p className="text-[11px] uppercase tracking-widest text-ash">Proof</p>
      <dl className="mt-1.5 space-y-1 text-[11px]">
        {evidence.baseline && (
          <div className="flex gap-2">
            <dt className="w-16 shrink-0 text-ash">baseline</dt>
            <dd className="break-all text-ivory/80">{evidence.baseline}</dd>
          </div>
        )}
        {evidence.payload && (
          <div className="flex gap-2">
            <dt className="w-16 shrink-0 text-ash">payload</dt>
            <dd className="break-all text-ivory/80">{evidence.payload}</dd>
          </div>
        )}
        {evidence.delta && (
          <div className="flex gap-2">
            <dt className="w-16 shrink-0 text-ash">difference</dt>
            <dd className="text-gold">{evidence.delta}</dd>
          </div>
        )}
      </dl>
      {evidence.verifierNote && (
        <p className="mt-1.5 text-[11px] text-ash">
          <span className="uppercase tracking-widest">Verifier: </span>
          {evidence.verifierNote}
          {evidence.replayed ? ' (replayed)' : ''}
        </p>
      )}
      {evidence.replay && (
        <>
          <button
            type="button"
            className="mt-2 text-[11px] text-ash underline-offset-2 hover:text-ivory hover:underline"
            onClick={() => setShowReplay((v) => !v)}
            aria-expanded={showReplay}
          >
            {showReplay ? 'Hide replay' : 'Show replay command'}
          </button>
          {showReplay && (
            <pre className="mt-1 overflow-x-auto border border-seam bg-black/30 p-2 text-[10px] leading-relaxed text-ivory/70">
              {evidence.replay}
            </pre>
          )}
        </>
      )}
    </div>
  )
}
