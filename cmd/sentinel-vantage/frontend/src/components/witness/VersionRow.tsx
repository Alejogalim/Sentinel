import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Circle,
  XCircle,
} from 'lucide-react'
import { Badge } from '../ui/badge'
import { Button } from '../ui/button'
import type { CheckRecord, Problem, Version } from './model'
import {
  changedCount,
  compareReason,
  firstStamped,
  legacyOf,
  plural,
  sizeLabel,
  stampDateUTC,
  stampTimeUTC,
  statusOf,
} from './model'

/**
 * One version in the ledger. The chip describes the record; a second line
 * describes today's comparison, so a valid record with a changed file never
 * reads as a failed proof.
 */
export function VersionRow({
  version,
  appName,
  check,
  checkError,
  checking,
  busy,
  onOpen,
  onCheck,
  onRecordAgain,
}: {
  version: Version
  appName: string
  check?: CheckRecord
  checkError?: Problem
  checking: boolean
  busy: boolean
  onOpen: (trigger: HTMLElement) => void
  onCheck: () => void
  onRecordAgain: () => void
}) {
  const state = statusOf(version, check)
  const stamped = firstStamped(version)
  const stampedISO = stamped.tsaGenTime ?? stamped.created
  const stampedLabel = stamped.tsaGenTime ? 'First stamped' : 'First recorded'
  const subject = version.proof.subjectName || appName
  const legacy = legacyOf(version)
  const changed = changedCount(check)
  const result = check?.result
  const notCompared = Boolean(result && !result.subjectChecked)
  const missingMarks = version.proof.canariesMissing?.length ?? 0
  const incompleteReason = !version.proof.tsa
    ? 'No timestamp was recorded.'
    : !version.proof.rekor
      ? 'No public log entry was recorded.'
      : version.proof.warnings?.[0]

  const Icon =
    state.kind === 'verified'
      ? CheckCircle2
      : state.kind === 'warning' || state.kind === 'incomplete'
        ? AlertTriangle
        : state.kind === 'problem'
          ? XCircle
          : Circle

  const iconTone =
    state.kind === 'verified'
      ? 'text-verdigris'
      : state.kind === 'recorded'
        ? 'text-ash'
        : 'text-amber'

  const action =
    state.kind === 'incomplete' ? (
      <Button type="button" variant="secondary" size="sm" onClick={onRecordAgain} disabled={busy}>
        Record again
      </Button>
    ) : state.kind === 'recorded' || state.kind === 'problem' ? (
      <Button
        type="button"
        variant="secondary"
        size="sm"
        onClick={onCheck}
        loading={checking}
        disabled={busy}
      >
        {checking ? 'Checking…' : 'Check'}
      </Button>
    ) : (
      <Button type="button" variant="secondary" size="sm" onClick={(e) => onOpen(e.currentTarget)}>
        View proof
      </Button>
    )

  return (
    <li className="px-5 py-4 transition-colors hover:bg-raised/30">
      <div className="grid gap-3 sm:grid-cols-[1.3fr_1fr_auto] sm:items-start">
        <button
          type="button"
          onClick={(e) => onOpen(e.currentTarget)}
          className="flex min-w-0 items-start gap-3 text-left focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
          aria-label={`Open proof for ${subject}`}
        >
          <Icon className={`mt-0.5 size-4 shrink-0 ${iconTone}`} strokeWidth={1.5} aria-hidden />
          <span className="min-w-0">
            <span className="block truncate text-[14px] font-medium text-ivory">{subject}</span>
            <span className="mt-0.5 flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] text-ash">
              <span>{sizeLabel(version.proof)}</span>
              <span>{plural(version.views.length, 'recording')}</span>
              <span>Last recorded {stampDateUTC(version.latest.created)}</span>
              {legacy && <span className="text-ash-dim">Older format</span>}
            </span>
          </span>
        </button>

        <div className="min-w-0 pl-7 sm:pl-0">
          <div className="text-[10px] text-ash-dim">{stampedLabel}</div>
          <div className="text-[13px] text-ivory">{stampDateUTC(stampedISO)}</div>
          <div className="font-mono text-[11px] text-ash">{stampTimeUTC(stampedISO)}</div>
        </div>

        <div className="flex flex-wrap items-center justify-end gap-2">
          <Badge tone={state.tone}>{state.label}</Badge>
          {action}
          <button
            type="button"
            onClick={(e) => onOpen(e.currentTarget)}
            className="rounded p-1 text-ash transition-colors hover:text-ivory focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
            aria-label={`Open proof details for ${subject}`}
          >
            <ChevronRight className="size-4" strokeWidth={1.5} aria-hidden />
          </button>
        </div>
      </div>

      {changed > 0 && (
        <button
          type="button"
          onClick={(e) => onOpen(e.currentTarget)}
          className="mt-2 block pl-7 text-left text-[11px] text-amber hover:text-amber/80"
        >
          {version.proof.kind === 'url'
            ? 'The page changed since this record. The record is unaffected.'
            : `${plural(changed, 'file')} changed since this record. The record is unaffected.`}
        </button>
      )}

      {notCompared && (
        <p className="mt-2 pl-7 text-[11px] leading-relaxed text-ash">
          Not compared — {compareReason(result?.subjectError)}. The record is unaffected.{' '}
          {state.kind !== 'problem' && (
            <button
              type="button"
              onClick={onCheck}
              disabled={busy}
              className="text-ivory underline decoration-seam underline-offset-2 hover:text-gold disabled:opacity-50"
            >
              Try again
            </button>
          )}
        </p>
      )}

      {state.kind === 'incomplete' && incompleteReason && (
        <p className="mt-2 pl-7 text-[11px] leading-relaxed text-amber">{incompleteReason}</p>
      )}

      {state.kind !== 'incomplete' && !notCompared && changed === 0 && missingMarks > 0 && (
        <p className="mt-2 pl-7 text-[11px] leading-relaxed text-amber">
          {plural(missingMarks, 'mark')} named but not found in the files.
        </p>
      )}

      {checkError && (
        <div role="alert" className="mt-2 ml-7 border border-amber/40 px-3 py-2">
          <p className="text-[11px] text-amber">{checkError.message}</p>
          <p className="mt-0.5 text-[11px] text-ash">{checkError.hint}</p>
        </div>
      )}
    </li>
  )
}
