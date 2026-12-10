import { useCallback, useEffect, useRef, useState } from 'react'
import { Download } from 'lucide-react'
import { api, type EvidenceCreated, type EvidenceSummary, type EvidenceVerify } from '../lib/api'
import { cn } from '../lib/utils'
import { Button } from './ui/button'
import { inputClass } from './screen/fields'
import { Step } from './screen/Step'
import { GroupedTable, RowPrimary } from './screen/GroupedTable'

type Kind = 'folder' | 'url' | 'text'

/** A short, readable stamp without pulling in a date library. */
function when(iso: string): string {
  const t = Date.parse(iso)
  if (Number.isNaN(t)) return iso
  return new Date(t).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

/** One half of the proof, shown as a word rather than a colour. */
function Mark({ ok, label }: { ok: boolean; label: string }) {
  return (
    <span
      className={cn(
        'border px-1.5 py-0.5 text-[11px]',
        ok ? 'border-verdigris/40 text-verdigris' : 'border-ember/40 text-ember',
      )}
    >
      {label} {ok ? 'ok' : 'failed'}
    </span>
  )
}

/**
 * The Evidence pack: the one artifact that answers "who copied us".
 *
 * It is deliberately separate from the snapshot timeline above it. A snapshot
 * proves the app existed at a time; a pack proves a *client* received marked
 * bytes, and names it. Nothing here is inferred: if a session cannot be tied to
 * a mark, the pack says so instead of guessing.
 */
/** The app this panel acts on: the fields the pack builder needs, nothing else. */
export type EvidenceApp = { id: number; name: string; root?: string; url?: string }

export function EvidencePanel({
  app,
  status,
  onToast,
}: {
  app: EvidenceApp
  status: 'online' | 'offline' | 'connecting'
  onToast: (message: string, kind: 'ok' | 'error') => void
}) {
  const [packs, setPacks] = useState<EvidenceSummary[]>([])
  const [loading, setLoading] = useState(false)
  const [kind, setKind] = useState<Kind>(app.root ? 'folder' : 'url')
  const [target, setTarget] = useState(app.root ?? app.url ?? '')
  const [busy, setBusy] = useState(false)
  const [created, setCreated] = useState<EvidenceCreated | null>(null)
  const [problem, setProblem] = useState<string | null>(null)
  const [verifying, setVerifying] = useState<string | null>(null)
  const [results, setResults] = useState<Record<string, EvidenceVerify>>({})
  const appRef = useRef(app.id)

  useEffect(() => {
    appRef.current = app.id
    setPacks([])
    setResults({})
    setCreated(null)
    setProblem(null)
    setKind(app.root ? 'folder' : 'url')
    setTarget(app.root ?? app.url ?? '')
  }, [app.id, app.root, app.url])

  const load = useCallback(async (id: number) => {
    setLoading(true)
    try {
      const list = await api.witnessEvidenceList(id)
      if (appRef.current !== id) return
      setPacks(Array.isArray(list) ? list : [])
    } catch {
      if (appRef.current === id) setPacks([])
    } finally {
      if (appRef.current === id) setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (status === 'online') void load(app.id)
  }, [app.id, status, load])

  async function build() {
    const value = target.trim()
    if (!value) {
      setProblem(kind === 'folder' ? 'Give the folder to examine.' : 'Give the address to examine.')
      return
    }
    setBusy(true)
    setProblem(null)
    setCreated(null)
    try {
      const suspect =
        kind === 'folder' ? { root: value } : kind === 'url' ? { url: value } : { text: value }
      const res = await api.witnessEvidenceCreate({ appId: app.id, suspect })
      setCreated(res)
      for (const w of res.warnings ?? []) {
        // A warning means the pack exists but is weaker than it looks; say why.
        onToast(w, 'error')
      }
      onToast(
        res.manifest.sessions.length > 0
          ? 'Evidence pack built and signed.'
          : 'Pack built. No session could be attributed — read the summary.',
        res.manifest.sessions.length > 0 ? 'ok' : 'error',
      )
      await load(app.id)
    } catch (e) {
      setProblem((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  async function download(id: string) {
    try {
      const blob = await api.witnessEvidenceBlob(id)
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `${id}.zip`
      a.click()
      URL.revokeObjectURL(url)
    } catch (e) {
      onToast((e as Error).message, 'error')
    }
  }

  async function verify(id: string) {
    setVerifying(id)
    try {
      const res = await api.witnessEvidenceVerify(id)
      setResults((r) => ({ ...r, [id]: res }))
      onToast(res.ok ? 'Pack verifies.' : 'Pack does not verify.', res.ok ? 'ok' : 'error')
    } catch (e) {
      onToast((e as Error).message, 'error')
    } finally {
      setVerifying(null)
    }
  }

  return (
    <Step
      id="witness"
      step={3}
      title="Build an evidence pack"
      description="A pack names who received a marked copy: it joins the watermarks, the session that was served them and the snapshot that proves the marks came first, then signs the lot."
      action={
        <div className="flex flex-col gap-1.5 lg:items-end">
          <Button variant="primary" onClick={() => void build()} disabled={busy || status !== 'online'} loading={busy}>
            Build evidence pack
          </Button>
          <span className="max-w-[260px] text-[12px] leading-snug text-ash lg:text-right">
            {kind === 'folder'
              ? 'The decoder reads the folder; nothing is uploaded.'
              : kind === 'url'
                ? 'The decoder reads the page; nothing is uploaded.'
                : 'Only the pasted text is examined.'}
          </span>
        </div>
      }
    >
      <div className="max-w-3xl space-y-4 text-[13px] leading-[1.55] text-ash">
        <p className="text-[12px]">
          An address is a network, not a person. The pack proves which client received what, and when; naming
          the person behind it needs a subpoena or a takedown. Anyone can check a pack with{' '}
          <code className="font-mono text-ivory">sentinel-vantage witness pack file.zip</code>.
        </p>

        <div role="radiogroup" aria-label="What to examine" className="flex flex-wrap gap-1">
          {(['folder', 'url', 'text'] as Kind[]).map((k) => (
            <button
              key={k}
              type="button"
              role="radio"
              aria-checked={kind === k}
              onClick={() => setKind(k)}
              className={cn(
                'h-10 flex-1 border px-3 text-[13px] transition-colors md:h-9',
                kind === k ? 'border-gold/60 text-ivory' : 'border-seam text-ash hover:border-gold/40 hover:text-ivory',
              )}
            >
              {k === 'folder' ? 'A copy on disk' : k === 'url' ? 'A live copy' : 'Pasted sample'}
            </button>
          ))}
        </div>

        {kind === 'text' ? (
          <textarea
            className={cn(inputClass, 'h-24 py-2')}
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="Paste the suspect content that may contain your watermarks"
            aria-label="Pasted sample"
          />
        ) : (
          <input
            className={inputClass}
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder={kind === 'folder' ? '/Users/you/clone' : 'http://localhost:5173'}
            aria-label={kind === 'folder' ? 'Suspect folder' : 'Suspect URL'}
          />
        )}

        {problem && (
          <p role="alert" className="text-[13px] text-ember">
            {problem}
          </p>
        )}

        {created && (
          <div className="border-t border-seam/60 pt-4">
            <p className="flex flex-wrap items-center gap-2 text-sm text-ivory">{created.id}</p>
            <p className="mt-1 text-[12px]">
              {created.manifest.sessions.length} session(s) named · {created.manifest.decoded.hits.length}{' '}
              canary hit(s) · {created.manifest.chain.ok ? 'ledger chain verifies' : 'ledger chain broken'}
            </p>
            <div className="mt-2 flex flex-wrap gap-2">
              <Mark ok={created.verify.sig} label="signature" />
              <Mark ok={created.verify.items} label="files" />
              <Mark ok={created.verify.chain} label="chain" />
            </div>
            <div className="mt-3 flex flex-wrap gap-2">
              <Button variant="secondary" size="sm" onClick={() => void download(created.id)}>
                <Download className="mr-2 size-4" strokeWidth={1.5} aria-hidden />
                Download pack
              </Button>
            </div>
            <pre className="mt-3 max-h-56 overflow-auto whitespace-pre-wrap font-mono text-[11px] leading-relaxed text-ash">
              {created.manifest.summary}
            </pre>
          </div>
        )}

        <div className="border-t border-seam/60 pt-4">
          <p className="text-[13px] font-medium text-ivory">Packs for this app</p>
          {loading && <p role="status" className="mt-1 text-[12px]">Reading packs…</p>}
          {!loading && packs.length === 0 && (
            <p className="mt-1 text-[12px]">No packs yet. Build one to document a copy.</p>
          )}
          {packs.length > 0 && (
            <GroupedTable
              caption="Evidence packs for this app"
              columns={['Built', 'Contents', 'Actions']}
              groups={[
                {
                  key: 'packs',
                  label: 'Packs for this app',
                  rows: packs.map((p) => ({
                    key: p.id,
                    primary: (
                      <RowPrimary
                        mono={false}
                        value={when(p.created)}
                        sub={`${p.sessions} session(s) · ${p.hits} hit(s)`}
                      />
                    ),
                    detail: `${p.signed ? 'signed' : 'unsigned'} · ${p.chainOk ? 'chain ok' : 'chain broken'}`,
                    status: (
                      <>
                        <Button variant="ghost" size="sm" onClick={() => void download(p.id)}>
                          Zip
                        </Button>
                        <Button
                          variant="secondary"
                          size="sm"
                          onClick={() => void verify(p.id)}
                          loading={verifying === p.id}
                        >
                          Verify
                        </Button>
                        {results[p.id] && <Mark ok={results[p.id].ok} label="pack" />}
                      </>
                    ),
                  })),
                },
              ]}
            />
          )}
        </div>
      </div>
    </Step>
  )
}
