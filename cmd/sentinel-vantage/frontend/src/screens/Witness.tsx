import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import {
  AlertTriangle,
  Check,
  ChevronDown,
  Download,
  FileCheck2,
  Fingerprint,
  Minus,
  ShieldCheck,
} from 'lucide-react'
import { api, CoreError, type VerifyResult, type WitnessBundle, type WitnessView } from '../lib/api'
import type { AppView } from '../lib/useApps'
import { useAppSelection } from '../lib/appSelection'
import type { CoreStatus } from '../lib/useCore'
import type { EventsState } from '../lib/useEvents'
import { EvidencePanel } from '../components/EvidencePanel'
import { Toaster, type Toast } from '../components/dragnet/Toaster'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogTitle } from '../components/ui/dialog'
import { copyText } from '../lib/clipboard'
import { cn } from '../lib/utils'

/** Files are listed up to this many in technical details; the count stays honest. */
const FILES_SHOWN = 100
/** Changed files are named up to this many before the list says "and N more". */
const CHANGED_SHOWN = 20

type Problem = { message: string; hint: string; unavailable: boolean }
type CheckRecord = { result: VerifyResult; at: string }

type Version = {
  key: string
  views: WitnessView[]
  first: WitnessView
  latest: WitnessView
  /** The recording that carries both proofs, when one exists. */
  proof: WitnessView
}

type ProofStatus = {
  kind: 'verified' | 'warning' | 'recorded' | 'incomplete' | 'problem'
  label: string
  tone: 'verdigris' | 'ash' | 'amber' | 'ember'
}

/**
 * The core answers {"error": "..."}, which lib/api turns into a CoreError.
 * 404 means this record or app is gone; 501 means a core built before the
 * Witness routes. Neither is the same as "the proof failed".
 */
function readProblem(e: unknown, what: 'list' | 'record' | 'snapshot' = 'record'): Problem {
  if (e instanceof CoreError) {
    const said = e.message.trim()
    if (what === 'list' && (e.status === 404 || e.status === 501)) {
      return {
        message: 'This core build has no Witness routes yet.',
        hint: 'Restart Vantage from this checkout. No code was uploaded.',
        unavailable: true,
      }
    }
    if (e.status === 404) {
      return {
        message: what === 'snapshot' ? 'That app no longer exists.' : 'That record no longer exists.',
        hint: 'It may belong to an app that was removed. Nothing was uploaded by the check.',
        unavailable: false,
      }
    }
    return {
      message: said || `The core answered ${e.status}.`,
      hint: 'Nothing was uploaded. Try again; if it keeps failing, the core log on :7710 has the reason.',
      unavailable: false,
    }
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return {
    message: said || 'The core did not answer.',
    hint: 'Witness runs on the local core at :7710. Start it with make dev and try again. No code was uploaded.',
    unavailable: false,
  }
}

/** Local, human date; an unreadable ISO value is shown as-is. */
function stamp(iso: string) {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

/** UTC is the unambiguous form a receipt and a third party should read. */
function stampUTC(iso: string) {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('en-GB', {
    dateStyle: 'medium',
    timeStyle: 'medium',
    timeZone: 'UTC',
  }) + ' UTC'
}

function shortDigest(digest: string) {
  return digest.length > 26 ? `${digest.slice(0, 16)}…${digest.slice(-8)}` : digest
}

/** A fingerprint is easier to compare in four-character groups. */
function groupedDigest(digest: string) {
  if (!digest) return 'No fingerprint recorded'
  return (digest.match(/.{1,4}/g) ?? [digest]).join(' ')
}

function slug(value: string) {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'app'
}

/** The name a downloaded proof file gets, and the name the receipt quotes. */
function proofFileName(view: WitnessView) {
  return `${slug(view.subjectName || 'proof')}-${view.created.slice(0, 10)}.witness.json`
}

/** The brand, not the hostname, on the surface a person reads. */
function authorityName(endpoint?: string) {
  if (!endpoint) return 'timestamp authority'
  try {
    const host = new URL(endpoint).hostname
    if (host === 'freetsa.org') return 'FreeTSA'
    if (host === 'timestamp.digicert.com') return 'DigiCert'
    if (host === 'timestamp.sectigo.com') return 'Sectigo'
    return host
  } catch {
    return endpoint
  }
}

function plural(n: number, one: string, many = `${one}s`) {
  return `${n} ${n === 1 ? one : many}`
}

function oldestFirst(a: WitnessView, b: WitnessView) {
  const ta = Date.parse(a.created)
  const tb = Date.parse(b.created)
  if (!Number.isNaN(ta) && !Number.isNaN(tb) && ta !== tb) return ta - tb
  return a.id - b.id
}

function newestFirst(a: WitnessView, b: WitnessView) {
  return oldestFirst(b, a)
}

/**
 * Group recordings into versions by the content fingerprint. The proof digest
 * deliberately covers the recording time, so two recordings of the same files
 * have different proof digests; contentDigest is the stable one.
 */
function makeVersions(bundles: WitnessView[]): Version[] {
  const groups = new Map<string, WitnessView[]>()
  for (const b of bundles) {
    const key = b.contentDigest || b.digest || `id:${b.id}`
    const list = groups.get(key)
    if (list) list.push(b)
    else groups.set(key, [b])
  }
  return [...groups.entries()]
    .map(([key, views]) => {
      const sorted = [...views].sort(oldestFirst)
      const first = sorted[0]
      const latest = sorted[sorted.length - 1]
      // The proof shown for a version is its newest complete recording. The
      // earliest date is kept separately: a version may have an incomplete
      // first recording and a complete later one, and a check must target the
      // recording whose proof the screen actually quotes.
      const complete = sorted.filter((v) => v.tsa && v.rekor)
      const proof = complete.length > 0 ? complete[complete.length - 1] : latest
      return { key, views: sorted, first, latest, proof }
    })
    .sort((a, b) => newestFirst(a.latest, b.latest))
}

function statusOf(version: Version, check?: CheckRecord): ProofStatus {
  if (!version.proof.tsa || !version.proof.rekor) {
    return { kind: 'incomplete', label: 'Incomplete', tone: 'amber' }
  }
  if (!check) return { kind: 'recorded', label: 'Recorded', tone: 'ash' }
  const r = check.result
  if (r.ok && r.digest && r.tsa && r.rekor) {
    // A clean proof is Verified; a proof that passed but reported a warning
    // (for example a claimed date far from the attested one) says so instead
    // of hiding the warning behind the badge.
    if ((r.problems?.length ?? 0) > 0) {
      return { kind: 'warning', label: 'Checked · warning', tone: 'amber' }
    }
    return { kind: 'verified', label: 'Verified', tone: 'verdigris' }
  }
  return { kind: 'problem', label: 'Proof problem', tone: 'ember' }
}

function changedCount(check?: CheckRecord) {
  if (!check?.result.subjectChecked || check.result.matchesCurrent) return 0
  return check.result.changed?.length ?? 0
}

function sizeLabel(b: WitnessView) {
  return b.kind === 'url' ? 'live page' : plural(b.fileCount, 'file')
}

function receiptText(version: Version, check: CheckRecord | undefined, appName: string): string {
  const v = version.proof
  const lines: string[] = []
  lines.push(`Proof of ${v.subjectName || appName || 'this app'}`)
  lines.push('')
  lines.push(`Recorded: ${stampUTC(v.created)}`)
  if (version.views.length > 1) {
    lines.push(`First recording: ${stampUTC(version.first.created)}`)
    lines.push(`This receipt quotes the proof recorded on ${stampUTC(v.created)}; the first recording is named for the history.`)
  }
  lines.push(`Content fingerprint: ${v.contentDigest}`)
  lines.push(`Proof file digest: ${v.digest}`)
  if (v.legacy) {
    lines.push('This is a legacy v1 proof: the recorded date is the owner’s claim and')
    lines.push('is not covered by the digest. The token time is the checkable date.')
  }
  const tsaVerified = Boolean(check?.result.tsa)
  if (v.tsa) {
    const when = v.tsaGenTime ? stampUTC(v.tsaGenTime) : 'time not recorded'
    lines.push(tsaVerified ? `Time signed: ${authorityName(v.tsaUrl)} · ${when}` : `Timestamp recorded: ${authorityName(v.tsaUrl)} · ${when} (not checked)`)
  } else {
    lines.push('Timestamp recorded: none')
  }
  if (v.rekor) {
    lines.push(`Public log: entry ${v.rekorUuid || 'recorded'}${v.rekorIndex !== undefined && v.rekorIndex > 0 ? ` (#${v.rekorIndex})` : ''}`)
  } else {
    lines.push('Public log: none')
  }
  lines.push(`Content: ${sizeLabel(v)}`)
  if (v.kind === 'url') {
    lines.push('This is a page record: the URL path, query, status and redirect are not')
    lines.push('part of the bundle, so a different path serving the same body is invisible.')
  }

  if (check) {
    lines.push('')
    lines.push(`Checked: ${stampUTC(check.at)}`)
    if (check.result.subjectChecked) {
      lines.push(check.result.matchesCurrent ? 'Content matches: yes' : `Content matches: no (${changedCount(check)} changed since this recording)`)
    } else {
      lines.push(`Content matches: not compared${check.result.subjectError ? ` (${check.result.subjectError})` : ''}`)
    }
    lines.push(`Proof file intact: ${check.result.digest ? 'yes' : 'no'}`)
    lines.push(`Timestamp checks out: ${check.result.tsa ? 'yes' : 'no'}`)
    lines.push(`Public log checks out: ${check.result.rekor ? 'yes' : 'no'}`)
    if (check.result.problems?.length) {
      lines.push('')
      lines.push('Problems:')
      for (const p of check.result.problems) lines.push(`- ${p}`)
    }
  } else {
    lines.push('')
    lines.push('Checked: not yet')
  }

  lines.push('')
  lines.push('What this proves')
  if (check?.result.ok && check.result.tsa && check.result.rekor) {
    const attested = v.tsaGenTime ? stampUTC(v.tsaGenTime) : stampUTC(v.created)
    lines.push(`This exact version existed by ${attested}.`)
    lines.push('The timestamp authority signed that time and the public log recorded the')
    lines.push('proof-file digest, which covers the content fingerprint.')
    if (check.result.subjectChecked && check.result.matchesCurrent) {
      lines.push(`The content still matched when checked on ${stampUTC(check.at)}.`)
    } else if (check.result.subjectChecked) {
      lines.push(`The app has changed since; this receipt is about the version recorded on ${stampUTC(v.created)}, not today's content.`)
    }
  } else if (check?.result.ok) {
    lines.push('The proof file is intact, but it is incomplete: one of the timestamp or')
    lines.push('public log halves is missing.')
  } else if (check) {
    lines.push('This record has not passed all three checks, so it is not yet a complete proof.')
  } else {
    lines.push('This record has not been checked yet.')
  }
  lines.push('')
  lines.push('What this does not prove')
  lines.push('That you wrote it, that the idea is original, or who copied it. A timestamp')
  lines.push('proves existence at a time, not authorship.')
  lines.push('')
  lines.push('Verify it yourself')
  lines.push(`  sentinel-vantage witness verify ${proofFileName(v)} --self`)
  lines.push('The proof file alone checks the time and the public log. To check the')
  if (v.kind === 'url') {
    lines.push('page as well, pass --url <address>; it fetches the page today.')
  } else {
    lines.push('files as well, pass --root <folder>.')
  }
  return lines.join('\n')
}

export function Witness({
  apps,
  status,
  onGoTo,
  events,
}: {
  apps: AppView[]
  status: CoreStatus
  onGoTo: (id: string) => void
  events?: EventsState
}) {
  const { selectedId: selected } = useAppSelection()
  const [bundles, setBundles] = useState<WitnessView[]>([])
  const [loadedFor, setLoadedFor] = useState<number | null>(null)
  const [listLoading, setListLoading] = useState(false)
  const [listProblem, setListProblem] = useState<Problem | null>(null)
  const [snapshotting, setSnapshotting] = useState(false)
  const [snapshotProblem, setSnapshotProblem] = useState<Problem | null>(null)
  const [checking, setChecking] = useState<number | null>(null)
  const [checks, setChecks] = useState<Record<number, CheckRecord>>({})
  const [checkErrors, setCheckErrors] = useState<Record<number, Problem>>({})
  const [detailFor, setDetailFor] = useState<Version | null>(null)
  const [receiptFor, setReceiptFor] = useState<Version | null>(null)
  const [showEvidence, setShowEvidence] = useState(false)
  const [announcement, setAnnouncement] = useState('')
  const [toasts, setToasts] = useState<Toast[]>([])
  const detailTrigger = useRef<HTMLButtonElement | null>(null)
  const receiptTrigger = useRef<HTMLButtonElement | null>(null)

  const selectedRef = useRef<number | null>(selected)
  const listSeq = useRef(0)

  useEffect(() => {
    selectedRef.current = selected
  }, [selected])

  // A result and a timeline belong to one app; switching starts clean.
  useEffect(() => {
    setBundles([])
    setLoadedFor(null)
    setChecks({})
    setCheckErrors({})
    setSnapshotProblem(null)
    setListProblem(null)
    setDetailFor(null)
    setReceiptFor(null)
    setShowEvidence(false)
    setChecking(null)
    setSnapshotting(false)
    setAnnouncement('')
  }, [selected])

  const loadList = useCallback(async (appId: number, quiet = false) => {
    const mine = ++listSeq.current
    if (!quiet) setListLoading(true)
    try {
      const list = await api.witnessBundles(appId)
      if (mine !== listSeq.current || appId !== selectedRef.current) return
      setBundles(Array.isArray(list) ? [...list].sort(newestFirst) : [])
      setListProblem(null)
      setLoadedFor(appId)
    } catch (e) {
      if (mine !== listSeq.current || appId !== selectedRef.current) return
      const problem = readProblem(e, 'list')
      setListProblem(problem)
      if (problem.unavailable) setBundles([])
      setLoadedFor(appId)
    } finally {
      if (mine === listSeq.current) setListLoading(false)
    }
  }, [])

  // Read the timeline when an app is picked or the core comes back. No timer:
  // the list changes only when the user acts, and the user can refresh.
  useEffect(() => {
    if (selected === null || status !== 'online') return
    void loadList(selected)
  }, [selected, status, loadList])

  // A scan can file an auto-snapshot in the background. The core publishes a
  // witness event; refresh the selected timeline so the new version appears
  // without the user guessing that Refresh is needed.
  useEffect(() => {
    if (selected === null || status !== 'online') return
    if (events?.last?.session !== 'witness') return
    void loadList(selected, true)
  }, [events?.last, selected, status, loadList])

  async function runCheck(id: number) {
    if (selected === null || checking !== null) return
    const appId = selected
    setChecking(id)
    setCheckErrors((prev) => {
      const next = { ...prev }
      delete next[id]
      return next
    })
    try {
      const result = await api.witnessVerify(appId, id)
      if (appId !== selectedRef.current) return
      setChecks((prev) => ({ ...prev, [id]: { result, at: new Date().toISOString() } }))
      if (result.ok && result.digest && result.tsa && result.rekor) {
        setAnnouncement(
          result.subjectChecked && result.matchesCurrent
            ? 'Check passed. The files match and the proof checks out.'
            : result.subjectChecked
              ? `Check passed. The proof is valid; ${plural(result.changed?.length ?? 0, 'file')} changed since this record.`
              : 'Check passed. The proof is valid; the app could not be compared.',
        )
      } else {
        setAnnouncement(`Check did not pass. ${result.problems?.join('. ') || 'The proof is incomplete.'}`)
      }
    } catch (e) {
      if (appId !== selectedRef.current) return
      const problem = readProblem(e, 'record')
      setCheckErrors((prev) => ({ ...prev, [id]: problem }))
      setAnnouncement(`The check could not run. ${problem.message}`)
    } finally {
      if (appId === selectedRef.current) setChecking(null)
    }
  }

  async function takeSnapshot() {
    if (selected === null || snapshotting) return
    const appId = selected
    const name = apps.find((a) => a.id === appId)?.name ?? 'the app'
    setSnapshotting(true)
    setSnapshotProblem(null)
    setAnnouncement(`Recording ${name}. Hashing the files and asking for a timestamp.`)
    try {
      const view = await api.witnessSnapshot(appId)
      if (appId !== selectedRef.current) return
      setBundles((prev) => [view, ...prev.filter((b) => b.id !== view.id)].sort(newestFirst))
      await loadList(appId, true)
      setAnnouncement(
        view.tsa && view.rekor
          ? 'Version recorded. The time is signed and the fingerprint is in the public log.'
          : 'Version recorded, but one half of the proof is missing. The record says which.',
      )
      // Check the recording the screen will quote. A new complete recording is
      // the best target; if this one is missing a half, there is nothing a
      // check can add.
      if (view.tsa && view.rekor) void runCheck(view.id)
    } catch (e) {
      if (appId !== selectedRef.current) return
      const problem = readProblem(e, 'snapshot')
      setSnapshotProblem(problem)
      setAnnouncement(`Recording failed: ${problem.message}`)
    } finally {
      if (appId === selectedRef.current) setSnapshotting(false)
    }
  }

  function pushToast(message: string, kind: 'ok' | 'error') {
    setToasts((prev) => [...prev.slice(-2), { id: Date.now() + Math.random(), text: message, tone: kind }])
  }

  function dismissToast(id: number) {
    setToasts((prev) => prev.filter((t) => t.id !== id))
  }

  async function downloadProof(view: WitnessView) {
    if (selected === null) return
    try {
      const bundle = await api.witnessBundle(selected, view.id)
      const body = JSON.stringify(bundle, null, 2)
      const url = URL.createObjectURL(new Blob([body], { type: 'application/json' }))
      const a = document.createElement('a')
      a.href = url
      a.download = proofFileName(view)
      document.body.appendChild(a)
      a.click()
      a.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
      pushToast('Proof file downloaded.', 'ok')
    } catch (e) {
      pushToast((e as Error).message, 'error')
    }
  }

  const app = apps.find((a) => a.id === selected)
  const unavailable = listProblem?.unavailable ?? false
  const ready = selected !== null && loadedFor === selected
  const shownBundles = ready ? bundles : []
  const versions = makeVersions(shownBundles)
  const blockedReason =
    status === 'connecting'
      ? 'The core is starting; records unlock when it answers.'
      : status !== 'online'
        ? 'The core is offline, so nothing can be hashed or timestamped.'
        : selected === null
          ? apps.length === 0
            ? 'Add an app first — a proof belongs to one.'
            : 'Pick an app above.'
          : unavailable
            ? 'This core build has no Witness routes yet.'
            : null

  const earliest = [...shownBundles].sort(oldestFirst)[0]
  const firstSigned = [...shownBundles]
    .filter((b) => b.tsa && b.tsaGenTime)
    .sort((a, b) => Date.parse(a.tsaGenTime ?? '') - Date.parse(b.tsaGenTime ?? ''))[0]
  const latest = versions[0]?.latest
  const loadingRecords = !ready && status !== 'offline' && listProblem === null
  const cannotRead = ready && (status !== 'online' || listProblem !== null) && bundles.length === 0

  return (
    <>
      <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
        <div className="max-w-2xl">
          <p className="text-[10px] uppercase tracking-widest text-ash">
            Witness{app ? ` · ${app.name}` : ''}
          </p>
          <h2 className="mt-1 font-display text-[26px] leading-tight text-ivory">
            Proof of what this app was
          </h2>
          <p className="mt-1.5 max-w-xl text-[13px] leading-[1.55] text-ash">
            Record a version before you ship or share it. Only fingerprints leave this machine — never
            your code.
          </p>
        </div>
        <div className="flex flex-col items-end gap-1.5">
          <Button
            type="button"
            variant="primary"
            onClick={() => void takeSnapshot()}
            disabled={status !== 'online' || selected === null || snapshotting || unavailable}
            loading={snapshotting}
            aria-describedby={blockedReason ? 'witness-record-why' : undefined}
          >
            Record this version
          </Button>
          {blockedReason ? (
            <p id="witness-record-why" className="max-w-[260px] text-right text-[11px] text-ash">
              {blockedReason}
            </p>
          ) : (
            <p className="max-w-[260px] text-right text-[11px] text-ash">
              Hashes here. Only the fingerprint is sent.
            </p>
          )}
        </div>
      </div>

      <p role="status" className="sr-only">
        {announcement}
      </p>

      {status === 'connecting' ? (
        <div className="mb-5 border border-seam bg-basalt px-4 py-3 text-sm text-ash">
          <span className="font-medium text-ivory">Connecting to the local core…</span> Records unlock
          when it answers on <code className="font-mono text-ivory">:7710</code>.
        </div>
      ) : status !== 'online' ? (
        <div className="mb-5 border border-seam bg-basalt px-4 py-3 text-sm text-ash">
          <span className="font-medium text-ivory">Vantage core is not running.</span> Records are made
          and checked by the local core on <code className="font-mono text-ivory">:7710</code>. Start it
          with <code className="font-mono text-ivory">make dev</code>; existing records stay on disk.
        </div>
      ) : null}

      {snapshotProblem && (
        <div role="alert" className="mb-5 border border-ember/40 bg-basalt px-4 py-3">
          <p className="text-sm text-ember">{snapshotProblem.message}</p>
          <p className="mt-1 text-xs text-ash">{snapshotProblem.hint}</p>
        </div>
      )}

      {listProblem && (
        <div
          role={listProblem.unavailable ? 'status' : 'alert'}
          className={cn(
            'mb-5 border bg-basalt px-4 py-3',
            listProblem.unavailable ? 'border-seam text-sm text-ash' : 'border-ember/40',
          )}
        >
          <p className={cn(listProblem.unavailable ? 'text-sm text-ash' : 'text-sm text-ember')}>
            <span className="font-medium text-ivory">{listProblem.message}</span> {listProblem.hint}
          </p>
        </div>
      )}

      {apps.length === 0 && status !== 'online' ? (
        <section className="border border-seam bg-panel px-6 py-10 text-center">
          <h3 className="text-sm font-semibold text-ivory">Can’t read the app list</h3>
          <p className="mx-auto mt-1.5 max-w-md text-[13px] text-ash">
            The local core is not answering, so this screen cannot tell you whether apps exist. Start it
            with make dev and refresh.
          </p>
        </section>
      ) : apps.length === 0 ? (
        <section className="border border-seam bg-panel px-6 py-10 text-center">
          <h3 className="text-sm font-semibold text-ivory">Add an app first</h3>
          <p className="mx-auto mt-1.5 max-w-md text-[13px] text-ash">
            A proof belongs to one app — a live URL or a source folder. Add it, then record the version
            you want to be able to prove.
          </p>
          <Button type="button" variant="secondary" className="mt-4" onClick={() => onGoTo('apps')}>
            Add an app
          </Button>
        </section>
      ) : selected === null ? (
        <section className="border border-seam bg-panel px-6 py-10 text-center">
          <p className="text-sm text-ash">Pick an app above to see its proof.</p>
        </section>
      ) : (
        <>
          <section aria-labelledby="witness-hero" className="border border-seam bg-panel px-6 py-5">
            <div className="flex flex-wrap items-end justify-between gap-5">
              <div>
                <p id="witness-hero" className="text-[10px] uppercase tracking-widest text-ash">
                  {loadingRecords
                    ? 'Reading records'
                    : cannotRead
                      ? 'Records unavailable'
                      : firstSigned
                        ? 'Earliest timestamped record'
                        : earliest
                          ? 'Earliest record'
                          : 'No proof yet'}
                </p>
                <p className="mt-1 font-display text-[30px] leading-none text-ivory">
                  {loadingRecords
                    ? 'Reading…'
                    : cannotRead
                      ? 'Can’t read records'
                      : firstSigned?.tsaGenTime
                        ? stamp(firstSigned.tsaGenTime)
                        : earliest
                          ? stamp(earliest.created)
                          : 'Nothing recorded'}
                </p>
                <p className="mt-2 text-xs text-ash">
                  {loadingRecords
                    ? 'Fetching this app’s recorded versions from the local core.'
                    : cannotRead
                      ? 'Start the local core on :7710 with make dev, then refresh. Existing records stay on disk.'
                      : firstSigned
                        ? `${checks[firstSigned.id]?.result.tsa ? 'Time signed by' : 'Timestamp recorded by'} ${authorityName(firstSigned.tsaUrl)}.`
                        : earliest
                          ? 'This record has no timestamp; the date is the machine’s claim.'
                          : 'A record is a fingerprint plus an outside timestamp.'}
                </p>
              </div>
              <div className="text-right text-xs text-ash">
                <p>
                  {plural(versions.length, 'version')} · {plural(bundles.length, 'recording')}
                </p>
                {latest && <p className="mt-1">Latest {stamp(latest.created)}</p>}
              </div>
            </div>

            <details className="mt-4 border-t border-seam pt-3">
              <summary className="cursor-pointer list-none text-[12px] text-ivory marker:hidden">
                How this works <span aria-hidden>▸</span>
              </summary>
              <div className="mt-3 grid gap-4 text-[12px] leading-snug text-ash sm:grid-cols-3">
                <p>
                  <span className="text-ivory">1 · Fingerprint.</span> Hash every file here. One byte
                  changes it.
                </p>
                <p>
                  <span className="text-ivory">2 · Sign the time.</span> An outside service signs the
                  fingerprint; it never sees the files.
                </p>
                <p>
                  <span className="text-ivory">3 · Log it publicly.</span> A public log records the
                  fingerprint so anyone can check it later.
                </p>
              </div>
              <p className="mt-3 max-w-2xl text-[11px] leading-snug text-ash">
                Recorded: file names, fingerprints, any tracing marks, and the time. Not recorded: file
                contents, code, or absolute paths. A changed app does not invalidate an old record; it
                just means the record describes that older version.
              </p>
            </details>
          </section>

          <section aria-labelledby="witness-versions" className="mt-6">
            <div className="mb-2 flex flex-wrap items-baseline justify-between gap-3">
              <h3 id="witness-versions" className="text-[11px] uppercase tracking-widest text-ash">
                Recorded versions · {ready ? versions.length : '…'}
              </h3>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => selected !== null && void loadList(selected)}
                disabled={status !== 'online' || selected === null || listLoading}
              >
                {listLoading ? 'Refreshing…' : 'Refresh'}
              </Button>
            </div>

            {!ready || (listLoading && bundles.length === 0) ? (
              <p role="status" className="text-sm text-ash">
                Reading records…
              </p>
            ) : versions.length === 0 ? (
              <div className="border border-seam bg-panel px-6 py-8">
                <h4 className="text-sm font-semibold text-ivory">
                  {cannotRead ? 'Records can’t be read right now' : 'No proof yet'}
                </h4>
                <p className="mt-1.5 max-w-xl text-[13px] leading-snug text-ash">
                  {cannotRead
                    ? 'The local core is not answering, so this screen cannot tell you whether records exist. Start it with make dev and refresh.'
                    : 'Record this version to prove it existed today. It takes a few seconds; your code never leaves this machine.'}
                </p>
                {!cannotRead && (
                  <div className="mt-4 grid gap-3 text-[12px] leading-snug text-ash sm:grid-cols-3">
                    <p>
                      <span className="text-ivory">Fingerprint</span> · every file hashed locally.
                    </p>
                    <p>
                      <span className="text-ivory">Signed time</span> · an outside authority attests the
                      date.
                    </p>
                    <p>
                      <span className="text-ivory">Public log</span> · a checkable receipt anyone can
                      verify.
                    </p>
                  </div>
                )}
              </div>
            ) : (
              <div className="border border-seam bg-panel">
                <ol className="divide-y divide-seam">
                  {versions.map((version) => {
                    const check = checks[version.proof.id]
                    const state = statusOf(version, check)
                    const changed = changedCount(check)
                    const isChecking = checking === version.proof.id
                    return (
                      <li key={version.key} className="transition-colors hover:bg-raised/40">
                        <div className="flex flex-wrap items-center gap-3 px-5 py-3.5">
                          <button
                            type="button"
                            className="min-w-0 flex-1 text-left focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
                            onClick={(e) => {
                              detailTrigger.current = e.currentTarget
                              setDetailFor(version)
                            }}
                          >
                            <span className="block text-[13px] font-medium text-ivory">
                              {stamp(version.views.length > 1 ? version.latest.created : version.first.created)}
                            </span>
                            <span className="mt-0.5 block text-[11px] text-ash">
                              {version.proof.subjectName || app?.name || 'app'} · {sizeLabel(version.proof)}
                              {version.views.length > 1
                                ? ` · first ${stamp(version.first.created)} · ${plural(version.views.length, 'recording')}`
                                : ''}
                              {version.proof.legacy ? ' · legacy proof' : ''}
                            </span>
                            {changed > 0 && (
                              <span className="mt-1 block text-[11px] text-amber">
                                {version.proof.kind === 'url'
                                  ? 'The page changed since this record'
                                  : `${plural(changed, 'file')} changed since this record`}
                              </span>
                            )}
                            {check?.result.subjectChecked === false && (
                              <span className="mt-1 block text-[11px] text-amber">
                                Not compared: {check.result.subjectError || 'the app is unavailable'}
                              </span>
                            )}
                            {state.kind === 'warning' && (
                              <span className="mt-1 block text-[11px] text-amber">
                                Check passed with {(check?.result.problems?.length ?? 0) === 1 ? 'a warning' : `${check?.result.problems?.length} warnings`}
                              </span>
                            )}
                            {state.kind === 'incomplete' && (
                              <span className="mt-1 block text-[11px] text-amber">
                                {!version.proof.tsa ? 'No timestamp' : 'No public log entry'}
                                {' · record again when the service is reachable'}
                              </span>
                            )}
                            {version.proof.kind === 'folder' &&
                              (version.proof.canariesMissing?.length ?? 0) > 0 && (
                                <span className="mt-1 block text-[11px] text-amber">
                                  {plural(version.proof.canariesMissing!.length, 'mark')} not found in
                                  the files
                                </span>
                              )}
                          </button>
                          <Badge tone={state.tone}>{state.label}</Badge>
                          <div className="flex items-center gap-1">
                            {state.kind === 'verified' || state.kind === 'warning' ? (
                              <Button
                                type="button"
                                variant="ghost"
                                size="sm"
                                aria-label={`Open the receipt for the proof recorded ${stamp(version.views.length > 1 ? version.latest.created : version.first.created)}`}
                                onClick={(e) => {
                                  receiptTrigger.current = e.currentTarget
                                  setReceiptFor(version)
                                }}
                              >
                                Receipt
                              </Button>
                            ) : state.kind === 'incomplete' ? (
                              <Button
                                type="button"
                                variant="secondary"
                                size="sm"
                                aria-label={`Record a new version of the app recorded ${stamp(version.views.length > 1 ? version.latest.created : version.first.created)}`}
                                onClick={() => void takeSnapshot()}
                                disabled={status !== 'online' || snapshotting}
                                loading={snapshotting}
                              >
                                Record again
                              </Button>
                            ) : (
                              <Button
                                type="button"
                                variant="secondary"
                                size="sm"
                                aria-label={`Check the proof recorded ${stamp(version.views.length > 1 ? version.latest.created : version.first.created)}`}
                                onClick={() => void runCheck(version.proof.id)}
                                disabled={status !== 'online' || checking !== null}
                                loading={isChecking}
                              >
                                {isChecking ? 'Checking…' : 'Check'}
                              </Button>
                            )}
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon"
                              onClick={(e) => {
                                detailTrigger.current = e.currentTarget
                                setDetailFor(version)
                              }}
                              aria-label={`Open details for the proof recorded ${stamp(version.views.length > 1 ? version.latest.created : version.first.created)}`}
                            >
                              <ChevronDown className="size-4" strokeWidth={1.5} aria-hidden />
                            </Button>
                          </div>
                        </div>
                        {checkErrors[version.proof.id] && (
                          <p role="alert" className="border-t border-ember/30 px-5 py-2 text-[11px] text-ember">
                            {checkErrors[version.proof.id].message}{' '}
                            <span className="text-ash">{checkErrors[version.proof.id].hint}</span>
                          </p>
                        )}
                      </li>
                    )
                  })}
                </ol>
              </div>
            )}
          </section>

          <section className="mt-6 border border-seam bg-panel">
            <button
              type="button"
              className="flex w-full flex-wrap items-center gap-3 px-5 py-4 text-left"
              aria-expanded={showEvidence}
              onClick={() => setShowEvidence((v) => !v)}
            >
              <ShieldCheck className="size-4 text-ash" strokeWidth={1.5} aria-hidden />
              <span className="min-w-0 flex-1">
                <span className="block text-[13px] font-medium text-ivory">Evidence packs</span>
                <span className="mt-0.5 block text-[11px] text-ash">
                  Name a copy and cite a proof. This is the “who copied us” artifact, separate from a
                  record.
                </span>
              </span>
              <ChevronDown
                className={cn('size-4 text-ash transition-transform', showEvidence && 'rotate-180')}
                strokeWidth={1.5}
                aria-hidden
              />
            </button>
            {showEvidence && app && (
              <div className="border-t border-seam p-4">
                <EvidencePanel
                  app={{ id: app.id, name: app.name, root: app.root, url: app.url }}
                  status={status}
                  onToast={pushToast}
                  proofs={bundles}
                />
              </div>
            )}
          </section>
        </>
      )}

      <Toaster toasts={toasts} onDismiss={dismissToast} />

      {detailFor && (
        <ProofDetail
          key={detailFor.proof.id}
          appId={selected ?? 0}
          version={detailFor}
          check={checks[detailFor.proof.id]}
          checking={checking === detailFor.proof.id}
          busy={checking !== null}
          checkError={checkErrors[detailFor.proof.id]}
          open={detailFor !== null}
          onOpenChange={(open) => {
            if (!open) {
              setDetailFor(null)
              window.requestAnimationFrame(() => detailTrigger.current?.focus())
            }
          }}
          onCheck={() => void runCheck(detailFor.proof.id)}
          onReceipt={() => {
            receiptTrigger.current = detailTrigger.current
            setDetailFor(null)
            setReceiptFor(detailFor)
          }}
          onDownload={() => void downloadProof(detailFor.proof)}
          onGoTo={onGoTo}
        />
      )}

      {receiptFor && (
        <ReceiptDialog
          key={`receipt-${receiptFor.proof.id}`}
          open={receiptFor !== null}
          version={receiptFor}
          check={checks[receiptFor.proof.id]}
          appName={app?.name ?? 'app'}
          onOpenChange={(open) => {
            if (!open) {
              setReceiptFor(null)
              window.requestAnimationFrame(() => (receiptTrigger.current ?? detailTrigger.current)?.focus())
            }
          }}
          onDownload={() => void downloadProof(receiptFor.proof)}
        />
      )}
    </>
  )
}

function CheckLine({
  label,
  state,
  detail,
  children,
}: {
  label: string
  state: 'ok' | 'warn' | 'missing' | 'idle'
  detail: string
  children?: ReactNode
}) {
  const Icon = state === 'ok' ? Check : state === 'warn' ? AlertTriangle : Minus
  return (
    <div className="flex gap-3 py-2.5">
      <Icon
        className={cn(
          'mt-0.5 size-4 shrink-0',
          state === 'ok' && 'text-verdigris',
          state === 'warn' && 'text-amber',
          state === 'missing' && 'text-ash',
          state === 'idle' && 'text-ash',
        )}
        strokeWidth={1.5}
        aria-hidden
      />
      <div className="min-w-0">
        <p className="text-[13px] text-ivory">{label}</p>
        <p className="mt-0.5 text-[11px] leading-snug text-ash">{detail}</p>
        {children}
      </div>
    </div>
  )
}

function ProofDetail({
  appId,
  version,
  check,
  checking,
  busy,
  checkError,
  open,
  onOpenChange,
  onCheck,
  onReceipt,
  onDownload,
  onGoTo,
}: {
  appId: number
  version: Version
  check?: CheckRecord
  checking: boolean
  busy: boolean
  checkError?: Problem
  open: boolean
  onOpenChange: (open: boolean) => void
  onCheck: () => void
  onReceipt: () => void
  onDownload: () => void
  onGoTo: (id: string) => void
}) {
  const [bundle, setBundle] = useState<WitnessBundle | null>(null)
  const [bundleProblem, setBundleProblem] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const v = version.proof
  const result = check?.result
  const state = statusOf(version, check)
  const changed = result?.changed ?? []

  useEffect(() => {
    if (!open) return
    let live = true
    setLoading(true)
    setBundle(null)
    setBundleProblem(null)
    api
      .witnessBundle(appId, v.id)
      .then((b) => {
        if (live) setBundle(b)
      })
      .catch((e) => {
        if (live) setBundleProblem((e as Error).message)
      })
      .finally(() => {
        if (live) setLoading(false)
      })
    return () => {
      live = false
    }
  }, [appId, open, v.id])

  const marks = bundle?.canaryChecks ?? v.canaryChecks ?? []
  const found = marks.filter((m) => m.found)
  const missing = marks.filter((m) => !m.found)
  const notes = bundle?.notes ?? v.notes ?? []
  const files = bundle?.subject?.files ?? []

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        aria-describedby="witness-detail-desc"
        className="w-[min(720px,calc(100vw-2rem))] max-h-[85vh] overflow-y-auto"
      >
        <DialogTitle>Proof of {v.subjectName || 'this app'}</DialogTitle>
        <DialogDescription id="witness-detail-desc">
          This proof was recorded {stampUTC(v.created)}
          {version.views.length > 1
            ? ` · ${version.views.length} recordings of this version · first ${stampUTC(version.first.created)}`
            : ''}
        </DialogDescription>

        <div className="mt-4 flex flex-wrap items-center gap-2">
          <Badge tone={state.tone}>{state.label}</Badge>
          {result?.subjectChecked && !result.matchesCurrent && (
            <span className="text-[11px] text-amber">
              {v.kind === 'url' ? 'The page changed since this record' : `${plural(changed.length, 'file')} changed since this record`}
            </span>
          )}
          {v.legacy && <Badge tone="ash">legacy proof</Badge>}
        </div>
        {v.legacy && (
          <p className="mt-2 text-[11px] leading-snug text-ash">
            Legacy v1 proof: the recorded date is the owner’s claim and is not covered by the
            digest. The timestamp token’s time is the checkable date.
          </p>
        )}

        <div className="mt-4 divide-y divide-seam border border-seam px-4">
          <CheckLine
            label={v.kind === 'url' ? 'Page matches' : 'Files match'}
            state={
              !result
                ? 'idle'
                : !result.subjectChecked
                  ? 'warn'
                  : result.matchesCurrent
                    ? 'ok'
                    : 'warn'
            }
            detail={
              !result
                ? 'Not checked yet. Check the proof to compare today’s app.'
                : !result.subjectChecked
                  ? `Not compared: ${result.subjectError || 'the app is unavailable'}`
                  : result.matchesCurrent
                    ? v.kind === 'url'
                      ? 'The page hash matches the recorded fingerprint.'
                      : `${plural(v.fileCount, 'file')} hash to the recorded fingerprint.`
                    : v.kind === 'url'
                      ? `The page no longer matches. The proof still stands for the version recorded on ${stampUTC(v.created)}.`
                      : `${plural(changed.length, 'file')} no longer ${changed.length === 1 ? 'matches' : 'match'}. The proof still stands for the version recorded on ${stampUTC(v.created)}.`
            }
          >
            {v.kind === 'url' && (
              <p className="mt-1 text-[10px] leading-snug text-ash">
                This record hashes the page body at {v.subjectName}. The path, query and status are
                not part of this bundle version.
              </p>
            )}
            {changed.length > 0 && (
              <ul className="mt-1.5 space-y-0.5">
                {changed.slice(0, CHANGED_SHOWN).map((f) => (
                  <li key={f} className="break-all font-mono text-[11px] text-ivory/90">
                    {f}
                  </li>
                ))}
                {changed.length > CHANGED_SHOWN && (
                  <li className="text-[11px] text-ash">
                    and {changed.length - CHANGED_SHOWN} more
                  </li>
                )}
              </ul>
            )}
          </CheckLine>

          <CheckLine
            label={result?.tsa ? 'Time signed' : 'Timestamp'}
            state={!v.tsa ? 'missing' : result && !result.tsa ? 'warn' : result?.tsa ? 'ok' : 'idle'}
            detail={
              !v.tsa
                ? 'No timestamp was recorded. This record’s date is the machine’s claim.'
                : result && !result.tsa
                  ? 'The timestamp did not check out. Keep the proof file and check again.'
                  : v.tsaGenTime
                    ? `${authorityName(v.tsaUrl)} · ${stampUTC(v.tsaGenTime)}${result?.tsa ? '' : ' · check to verify'}`
                    : `${authorityName(v.tsaUrl)} · time not recorded`
            }
          />

          <CheckLine
            label="Public log"
            state={!v.rekor ? 'missing' : result && !result.rekor ? 'warn' : result?.rekor ? 'ok' : 'idle'}
            detail={
              !v.rekor
                ? 'No public log entry was recorded.'
                : result && !result.rekor
                  ? 'The log entry did not check out, or it could not be checked offline.'
                  : v.rekorUuid
                    ? `Public log entry ${v.rekorUuid}${v.rekorIndex !== undefined && v.rekorIndex > 0 ? ` (#${v.rekorIndex})` : ''}${result?.rekor ? '' : ' · check to verify'}`
                    : 'Public log entry recorded.'
            }
          />
        </div>

        <div className="mt-4 border border-seam px-4 py-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-[10px] uppercase tracking-widest text-ash">Content fingerprint</p>
            <CopyValue value={v.contentDigest} label="Copy fingerprint" what="content fingerprint" />
          </div>
          <p className="mt-1 break-all font-mono text-[12px] leading-relaxed text-ivory">
            {groupedDigest(v.contentDigest)}
          </p>
          <p className="mt-1 text-[11px] text-ash">
            Same files, same fingerprint. One byte changes it. This fingerprint groups recordings of
            this version; the proof-file digest below also covers the date and marks.
          </p>
        </div>

        {result?.problems && result.problems.length > 0 && (
          <div role="alert" className="mt-4 border border-amber/40 px-4 py-3">
            <p className="text-[12px] font-medium text-amber">What the check reported</p>
            <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[11px] leading-snug text-ivory/90">
              {result.problems.map((p) => (
                <li key={p}>{p}</li>
              ))}
            </ul>
          </div>
        )}

        <div className="mt-4 flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={onCheck}
            disabled={busy}
            loading={checking}
          >
            {checking ? 'Checking…' : busy ? 'Another check is running…' : result ? 'Check again' : 'Check proof'}
          </Button>
          <Button type="button" variant="secondary" size="sm" onClick={onReceipt}>
            <FileCheck2 className="size-4" strokeWidth={1.5} aria-hidden />
            Receipt
          </Button>
          <Button type="button" variant="ghost" size="sm" onClick={onDownload}>
            <Download className="size-4" strokeWidth={1.5} aria-hidden />
            Download proof file
          </Button>
        </div>
        {checkError && (
          <div role="alert" className="mt-3 border border-ember/40 px-3 py-2">
            <p className="text-[12px] text-ember">{checkError.message}</p>
            <p className="mt-0.5 text-[11px] text-ash">{checkError.hint}</p>
          </div>
        )}

        <details className="mt-4 border-t border-seam pt-3">
          <summary className="cursor-pointer list-none text-[12px] text-ivory marker:hidden">
            Recordings of this version · {version.views.length}
          </summary>
          <ul className="mt-2 space-y-1 text-[11px] text-ash">
            {version.views.map((r) => (
              <li key={r.id} className="flex flex-wrap justify-between gap-2">
                <span>{stamp(r.created)}</span>
                <span className="font-mono">{r.tsa ? 'time signed' : 'no timestamp'} · {r.rekor ? 'logged' : 'no log'}</span>
              </li>
            ))}
          </ul>
        </details>

        <details className="mt-3 border-t border-seam pt-3">
          <summary className="cursor-pointer list-none text-[12px] text-ivory marker:hidden">
            Tracing marks
          </summary>
          {v.kind === 'url' ? (
            <p className="mt-2 text-[11px] leading-snug text-ash">
              A URL record hashes the page it fetched. It cannot locate marks planted in source files,
              so none are claimed here.
            </p>
          ) : marks.length === 0 ? (
            <>
              <p className="mt-2 text-[11px] leading-snug text-ash">
                This version carried no tracing marks. Set them up in Tripwire before your next record
                if you want a copy to be traceable.
              </p>
              <Button type="button" variant="ghost" size="sm" className="mt-2" onClick={() => onGoTo('tripwire')}>
                Set up marks in Tripwire
              </Button>
            </>
          ) : (
            <>
              {found.length > 0 && (
                <ul className="mt-2 space-y-1">
                  {found.map((m) => (
                    <li key={`${m.value}-${m.file}-${m.line}`} className="font-mono text-[11px] text-ivory">
                      {m.value}
                      <span className="ml-2 text-ash">
                        {m.file}
                        {m.line ? `:${m.line}` : ''}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
              {missing.length > 0 && (
                <>
                  <p className="mt-2 text-[11px] text-amber">
                    {plural(missing.length, 'mark')} named but not found in the files. They are
                    declared, not planted, so they do not trace this copy.
                  </p>
                  <div className="mt-2">
                    <Button type="button" variant="ghost" size="sm" onClick={() => onGoTo('tripwire')}>
                      Plant marks for your next record
                    </Button>
                  </div>
                  <details className="mt-2">
                    <summary className="cursor-pointer text-[11px] text-ash">Show the marks</summary>
                    <ul className="mt-1 flex flex-wrap gap-1.5">
                      {missing.map((m) => (
                        <li key={m.value} className="border border-seam px-1.5 py-0.5 font-mono text-[10px] text-ash">
                          {m.value}
                        </li>
                      ))}
                    </ul>
                  </details>
                </>
              )}
            </>
          )}
        </details>

        {notes.length > 0 && (
          <details className="mt-3 border-t border-seam pt-3">
            <summary className="cursor-pointer list-none text-[12px] text-ivory marker:hidden">
              Partial record · {plural(notes.length, 'detail')} left out
            </summary>
            <ul className="mt-2 list-disc space-y-0.5 pl-4 text-[11px] leading-snug text-ash">
              {notes.map((n) => (
                <li key={n}>{n}</li>
              ))}
            </ul>
          </details>
        )}

        <details className="mt-3 border-t border-seam pt-3">
          <summary className="cursor-pointer list-none text-[12px] text-ivory marker:hidden">
            Technical details
          </summary>
          <dl className="mt-2 space-y-1.5 text-[11px]">
            <div className="flex justify-between gap-4">
              <dt className="text-ash">Digest rule</dt>
              <dd className="text-ivory">{v.digestAlg || 'legacy (sha256-v1)'}</dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-ash">Timestamp authority</dt>
              <dd className="truncate text-ivory" title={v.tsaUrl}>{v.tsaUrl || 'none'}</dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-ash">Trust anchor</dt>
              <dd className="text-ivory">{v.tsaAnchor || 'none'}</dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-ash">Rekor entry</dt>
              <dd className="truncate font-mono text-ivory" title={v.rekorUuid}>{v.rekorUuid || 'none'}</dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-ash">Proof digest</dt>
              <dd className="break-all font-mono text-ivory">{v.digest}</dd>
            </div>
          </dl>
          {loading && <p role="status" className="mt-2 text-[11px] text-ash">Reading the proof file…</p>}
          {bundleProblem && <p className="mt-2 text-[11px] text-amber">{bundleProblem}</p>}
          {files.length > 0 && (
            <div className="mt-3">
              <p className="text-[10px] uppercase tracking-widest text-ash">File hashes</p>
              <ul className="mt-1 space-y-0.5">
                {files.slice(0, FILES_SHOWN).map((f) => (
                  <li key={f.path} className="flex justify-between gap-3 text-[11px]">
                    <span className="truncate font-mono text-ivory" title={f.path}>{f.path}</span>
                    <span className="shrink-0 font-mono text-ash">{shortDigest(f.sha256)}</span>
                  </li>
                ))}
              </ul>
              {files.length > FILES_SHOWN && (
                <p className="mt-1 text-[11px] text-ash">
                  Showing {FILES_SHOWN} of {files.length} files. The fingerprint covers all of them.
                </p>
              )}
            </div>
          )}
        </details>

        <div className="mt-5 flex justify-end">
          <DialogClose asChild>
            <Button type="button" variant="ghost">Close</Button>
          </DialogClose>
        </div>
      </DialogContent>
    </Dialog>
  )
}

function ReceiptDialog({
  open,
  version,
  check,
  appName,
  onOpenChange,
  onDownload,
}: {
  open: boolean
  version: Version
  check?: CheckRecord
  appName: string
  onOpenChange: (open: boolean) => void
  onDownload: () => void
}) {
  const text = receiptText(version, check, appName)
  const [copied, setCopied] = useState<'idle' | 'ok' | 'failed'>('idle')
  const timer = useRef<number | undefined>(undefined)

  useEffect(() => () => {
    if (timer.current) window.clearTimeout(timer.current)
  }, [])

  async function copy() {
    const ok = await copyText(text)
    if (timer.current) window.clearTimeout(timer.current)
    setCopied(ok ? 'ok' : 'failed')
    timer.current = window.setTimeout(() => setCopied('idle'), 3000)
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        aria-describedby="receipt-desc"
        className="w-[min(680px,calc(100vw-2rem))] max-h-[85vh] overflow-y-auto"
      >
        <DialogTitle>Proof receipt</DialogTitle>
        <DialogDescription id="receipt-desc">
          A plain-language summary you can hand to someone who doubts the date. It is not the proof
          file; send that too.
        </DialogDescription>
        <pre
          tabIndex={0}
          role="group"
          aria-label="Receipt text"
          className="scroll-thin mt-4 max-h-[52vh] overflow-auto whitespace-pre-wrap border border-seam bg-void/60 p-4 font-mono text-[11px] leading-relaxed text-ivory"
        >
          {text}
        </pre>
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <Button type="button" variant="primary" size="sm" onClick={() => void copy()}>
            Copy receipt
          </Button>
          <Button type="button" variant="secondary" size="sm" onClick={onDownload}>
            <Download className="size-4" strokeWidth={1.5} aria-hidden />
            Download proof file
          </Button>
          <span role="status" aria-live="polite" className={cn('text-[11px]', copied === 'failed' ? 'text-ember' : 'text-verdigris')}>
            {copied === 'ok' ? 'Copied' : copied === 'failed' ? 'Copy failed — select the text instead.' : ''}
          </span>
          <DialogClose asChild>
            <Button type="button" variant="ghost" size="sm" className="ml-auto">Close</Button>
          </DialogClose>
        </div>
      </DialogContent>
    </Dialog>
  )
}

function CopyValue({ value, label, what }: { value: string; label: string; what: string }) {
  const [state, setState] = useState<'idle' | 'ok' | 'failed'>('idle')
  const timer = useRef<number | undefined>(undefined)

  useEffect(() => () => {
    if (timer.current) window.clearTimeout(timer.current)
  }, [])

  async function copy() {
    const ok = await copyText(value)
    if (timer.current) window.clearTimeout(timer.current)
    setState(ok ? 'ok' : 'failed')
    timer.current = window.setTimeout(() => setState('idle'), 3000)
  }

  return (
    <span className="inline-flex items-center gap-2">
      <Button type="button" variant="ghost" size="sm" className="h-7 px-2 text-[11px]" onClick={() => void copy()}>
        <Fingerprint className="size-3.5" strokeWidth={1.5} aria-hidden />
        {label}
        <span className="sr-only"> for the {what}</span>
      </Button>
      <span role="status" aria-live="polite" className={cn('text-[11px]', state === 'failed' ? 'text-ember' : 'text-verdigris')}>
        {state === 'ok' ? 'Copied' : state === 'failed' ? 'Copy failed' : ''}
      </span>
    </span>
  )
}
