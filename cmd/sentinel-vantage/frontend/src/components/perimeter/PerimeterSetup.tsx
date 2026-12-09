import { useEffect, useRef, useState } from 'react'
import {
  api,
  CoreError,
  type PerimeterOverview,
  type PerimeterPackageResult,
} from '../../lib/api'
import { copyText } from '../../lib/clipboard'
import { hasNativePicker, pickFolder } from '../../lib/pickFolder'
import { AgentLaunch } from '../agent/AgentLaunch'
import { Button } from '../ui/button'
import { problemOf } from './format'

const inputClass =
  'h-9 w-full rounded-md border border-ash/40 bg-void px-3 text-[13px] text-ivory placeholder:text-ash disabled:opacity-60'
const labelClass = 'mb-1.5 block text-[12px] font-medium text-ash'

/**
 * The three steps that put a gateway in front of the app: write the package for
 * the server, run it there, then paste the address it answers on. Every field and
 * every error is the user's, verbatim — nothing is guessed on their behalf.
 */
export function PerimeterSetup({
  appId,
  appName,
  appUrl,
  hasFolder,
  overview,
  onChanged,
  onSelfTest,
  selfTestBusy,
  selfTestDone,
}: {
  appId: number
  appName: string
  appUrl?: string
  /** The app's source folder: without one the agent has nothing to write into. */
  hasFolder: boolean
  overview: PerimeterOverview
  onChanged: () => void
  onSelfTest: () => void
  selfTestBusy: boolean
  selfTestDone: boolean
}) {
  const target = overview.target
  const [dir, setDir] = useState('')
  const [upstream, setUpstream] = useState(() => overview.status?.upstream ?? appUrl ?? '')
  const [adminHost, setAdminHost] = useState('')
  const [packaged, setPackaged] = useState<PerimeterPackageResult | null>(null)
  const [packagedTargetId, setPackagedTargetId] = useState<number | null>(null)
  const [packaging, setPackaging] = useState(false)
  const [packageError, setPackageError] = useState<string | null>(null)

  const [adminUrl, setAdminUrl] = useState(target?.adminUrl ?? '')
  const [publicUrl, setPublicUrl] = useState(target?.publicUrl ?? overview.status?.publicUrl ?? '')
  const [connecting, setConnecting] = useState(false)
  const [connectError, setConnectError] = useState<string | null>(null)
  const [connected, setConnected] = useState(false)

  const [copied, setCopied] = useState(false)
  const timer = useRef<number | undefined>(undefined)

  useEffect(
    () => () => {
      if (timer.current) window.clearTimeout(timer.current)
    },
    [],
  )

  // A package generated in an earlier visit still owns its token: reconnect it
  // instead of asking the server for a second package.
  useEffect(() => {
    let alive = true
    api
      .perimeterTargets()
      .then((targets) => {
        if (!alive) return
        const mine = targets
          .filter((t) => t.kind === 'remote' && t.appId === appId)
          .sort((a, b) => b.id - a.id)[0]
        if (!mine) return
        setPackagedTargetId(mine.id)
        if (mine.adminUrl) setAdminUrl(mine.adminUrl)
        if (mine.publicUrl) setPublicUrl(mine.publicUrl)
      })
      .catch(() => {
        /* no targets route or no target: the three steps still work */
      })
    return () => {
      alive = false
    }
  }, [appId])

  async function browse() {
    const picked = await pickFolder()
    if (picked) setDir(picked)
  }

  async function generate() {
    if (packaging || dir.trim() === '') return
    setPackaging(true)
    setPackageError(null)
    setPackaged(null)
    try {
      const res = await api.perimeterPackage({
        appId,
        dir: dir.trim(),
        upstream: upstream.trim() || undefined,
        adminHost: adminHost.trim() || undefined,
      })
      setPackaged(res)
      setPackagedTargetId(res.targetId)
      if (!adminUrl && adminHost.trim()) setAdminUrl(`https://${adminHost.trim()}:7701`)
      onChanged()
    } catch (e) {
      setPackageError(problemOf(e))
    } finally {
      setPackaging(false)
    }
  }

  async function connect() {
    const id = target?.id ?? packagedTargetId ?? packaged?.targetId
    if (id === undefined || connecting) return
    if (adminUrl.trim() === '' || publicUrl.trim() === '') return
    setConnecting(true)
    setConnectError(null)
    try {
      await api.perimeterPatchTarget(id, {
        adminUrl: adminUrl.trim(),
        publicUrl: publicUrl.trim(),
      })
      setConnected(true)
      onChanged()
    } catch (e) {
      // The core answers 400 with the reason in plain words: certificate, token,
      // unreachable. That sentence is the one shown.
      setConnectError(e instanceof CoreError ? e.message : problemOf(e))
    } finally {
      setConnecting(false)
    }
  }

  async function copyCommand() {
    const ok = await copyText('docker compose up -d')
    setCopied(ok)
    if (timer.current) window.clearTimeout(timer.current)
    timer.current = window.setTimeout(() => setCopied(false), 2500)
  }

  const packageFiles = packaged?.files ?? []
  const targetReady = target?.kind === 'remote' && Boolean(target.adminUrl)

  return (
    <section
      aria-labelledby="perimeter-setup-title"
      className="border border-seam bg-basalt px-5 py-4"
    >
      <h2 id="perimeter-setup-title" className="text-[14px] font-semibold text-ivory">
        Put Perimeter in front of {appName}
      </h2>
      <p className="mt-1 max-w-[70ch] text-[13px] leading-[1.55] text-ash">
        Perimeter runs next to your app on its server. Sentinel writes the package, you start it
        with Docker, then Sentinel connects to it over a pinned certificate.
      </p>

      <div className="mt-3 border border-seam/60 bg-void px-3 py-3">
        <p className="max-w-[70ch] text-[12px] leading-[1.55] text-ash">
          Or hand the gateway config to your own coding agent: it writes the file into the app's
          folder, and you still start it on the server and connect it below.
        </p>
        <div className="mt-2">
          <AgentLaunch
            appId={appId}
            items={['P-perimeter']}
            label="Put it in front with my agent"
            size="sm"
            align="start"
            disabled={!hasFolder}
          />
          {!hasFolder && (
            <p className="mt-1.5 text-[11px] leading-relaxed text-ash">
              Add {appName}’s source folder on the Apps screen to let your agent do this.
            </p>
          )}
        </div>
      </div>

      {/* Step 1 */}
      <div className="mt-4 border-t border-seam/60 pt-4">
        <h3 className="text-[12px] font-medium text-ivory">1 · Generate the package</h3>
        <div className="mt-2 grid gap-3 md:grid-cols-3">
          <div>
            <label htmlFor="perimeter-dir" className={labelClass}>
              Folder on this machine
            </label>
            <div className="flex gap-2">
              <input
                id="perimeter-dir"
                className={inputClass}
                value={dir}
                onChange={(e) => setDir(e.target.value)}
                placeholder="/home/you/sentinel-package"
                autoComplete="off"
                spellCheck={false}
              />
              {hasNativePicker() && (
                <Button type="button" variant="secondary" size="sm" onClick={() => void browse()}>
                  Browse
                </Button>
              )}
            </div>
          </div>
          <div>
            <label htmlFor="perimeter-upstream" className={labelClass}>
              App address on the server
            </label>
            <input
              id="perimeter-upstream"
              className={inputClass}
              value={upstream}
              onChange={(e) => setUpstream(e.target.value)}
              placeholder="http://127.0.0.1:8080"
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <div>
            <label htmlFor="perimeter-admin-host" className={labelClass}>
              Admin host <span className="text-ash-dim">(the certificate name)</span>
            </label>
            <input
              id="perimeter-admin-host"
              className={inputClass}
              value={adminHost}
              onChange={(e) => setAdminHost(e.target.value)}
              placeholder="app.example.com"
              autoComplete="off"
              spellCheck={false}
            />
          </div>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <Button
            type="button"
            variant="primary"
            size="sm"
            loading={packaging}
            disabled={dir.trim() === '' || packaging}
            onClick={() => void generate()}
          >
            Generate package
          </Button>
          {dir.trim() === '' && (
            <span className="text-[11px] text-ash">
              Choose a folder first. The package is written there and nothing is uploaded.
            </span>
          )}
        </div>

        {packageError && (
          <p role="alert" className="mt-3 rounded-md border border-ember/40 bg-void px-3 py-2 text-[12px] text-ember">
            {packageError}
          </p>
        )}

        {packaged && (
          <div className="mt-3 rounded-md border border-seam/60 bg-void px-3 py-3">
            <p className="text-[12px] text-ivory">
              Wrote {packageFiles.length} {packageFiles.length === 1 ? 'file' : 'files'} to{' '}
              <span className="break-all font-mono text-[11px]">{packaged.dir}</span>
            </p>
            <ul className="mt-2 flex flex-wrap gap-1.5">
              {packageFiles.map((f) => (
                <li key={f} className="border border-seam/70 px-1.5 py-0.5 font-mono text-[10px] text-ash">
                  {f}
                </li>
              ))}
            </ul>
            <p className="mt-2 text-[11px] text-ash">
              Certificate fingerprint{' '}
              <code className="break-all font-mono text-ivory">{packaged.certSha256 || 'not reported'}</code>
            </p>
            {(packaged.steps ?? []).length > 0 && (
              <ol className="mt-2 list-decimal space-y-0.5 pl-5 text-[12px] text-ash">
                {packaged.steps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
            )}
          </div>
        )}
      </div>

      {/* Step 2 */}
      <div className="mt-4 border-t border-seam/60 pt-4">
        <h3 className="text-[12px] font-medium text-ivory">2 · Start it on your server</h3>
        <p className="mt-1 text-[12px] text-ash">
          Copy the folder to the server, then run this from inside it.
        </p>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <code className="rounded border border-seam/60 bg-void px-3 py-1.5 font-mono text-[12px] text-ivory">
            docker compose up -d
          </code>
          <Button type="button" variant="ghost" size="sm" onClick={() => void copyCommand()}>
            {copied ? 'Copied' : 'Copy'}
          </Button>
        </div>
      </div>

      {/* Step 3 */}
      <div className="mt-4 border-t border-seam/60 pt-4">
        <h3 className="text-[12px] font-medium text-ivory">3 · Connect Sentinel to it</h3>
        <p className="mt-1 max-w-[70ch] text-[12px] text-ash">
          Use the admin address and the certificate name. The token is in the package; Sentinel
          reads it from its own store.
        </p>
        <div className="mt-2 grid gap-3 md:grid-cols-2">
          <div>
            <label htmlFor="perimeter-admin-url" className={labelClass}>
              Admin URL
            </label>
            <input
              id="perimeter-admin-url"
              className={inputClass}
              value={adminUrl}
              onChange={(e) => {
                setAdminUrl(e.target.value)
                setConnected(false)
              }}
              placeholder="https://app.example.com:7701"
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <div>
            <label htmlFor="perimeter-public-url" className={labelClass}>
              Public URL
            </label>
            <input
              id="perimeter-public-url"
              className={inputClass}
              value={publicUrl}
              onChange={(e) => {
                setPublicUrl(e.target.value)
                setConnected(false)
              }}
              placeholder="https://app.example.com"
              autoComplete="off"
              spellCheck={false}
            />
          </div>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <Button
            type="button"
            variant="secondary"
            size="sm"
            loading={connecting}
            disabled={
              (target?.id ?? packagedTargetId ?? packaged?.targetId) === undefined ||
              adminUrl.trim() === '' ||
              publicUrl.trim() === '' ||
              connecting
            }
            onClick={() => void connect()}
          >
            Connect
          </Button>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            loading={selfTestBusy}
            disabled={!overview.connected || selfTestBusy}
            onClick={onSelfTest}
          >
            Run self-test
          </Button>
          {targetReady && !connected && !overview.connected && (
            <span className="text-[11px] text-ash">Saved. Reconnect to check the certificate and token.</span>
          )}
          {connected && (
            <span role="status" className="text-[12px] text-verdigris">
              Connected. Run the self-test to prove the gateway is in the path.
            </span>
          )}
          {selfTestDone && !connected && (
            <span className="text-[11px] text-ash">
              A self-test has already run for this app; its result is below.
            </span>
          )}
        </div>
        {connectError && (
          <p role="alert" className="mt-3 rounded-md border border-ember/40 bg-void px-3 py-2 text-[12px] text-ember">
            {connectError}
          </p>
        )}
      </div>
    </section>
  )
}
