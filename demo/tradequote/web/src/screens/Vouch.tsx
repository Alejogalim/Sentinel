import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react'
import {
  ApiError,
  exportMaterials,
  vouchLoginBegin,
  vouchLoginFinish,
  vouchLogout,
  vouchRegisterBegin,
  vouchRegisterFinish,
  vouchStatus,
} from '../api'
import type { MaterialsExport, VouchStatus } from '../api'
import {
  createPasskey,
  credentialToJSON,
  describeCeremonyError,
  getPasskey,
  passkeysSupported,
  secureContextOk,
} from '../lib/webauthn'

type Notice = {
  kind: 'ok' | 'error' | 'info'
  text: string
  next?: string
  action?: { label: string; href: string }
}
type StatusProblem = { text: string; next: string }
type Busy = null | 'register' | 'login' | 'logout' | 'export'

function describeFailure(error: unknown, action: 'enrolment' | 'sign in'): Notice {
  if (error instanceof ApiError) {
    if (error.status === 404) {
      return {
        kind: 'error',
        text: `The core has no passkey ${action} endpoint yet (404).`,
        next: 'Vouch is not switched on in this build. Everything else works the same — try again once the API has the routes.',
      }
    }
    if (error.status === 401 || error.status === 403) {
      return {
        kind: 'error',
        text: `The core refused the ${action}: ${error.message}.`,
        next: 'Check the name you entered, then try again.',
      }
    }
    return {
      kind: 'error',
      text: `The core rejected the ${action}: ${error.message}.`,
      next: 'Try again. If it repeats, use the name you enrolled with.',
    }
  }
  return describeCeremonyError(error, action)
}

function saveFile({ blob, filename }: MaterialsExport) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.rel = 'noopener'
  document.body.append(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 10_000)
}

export default function Vouch() {
  const uid = useId()
  const nameId = `${uid}-name`
  const hintId = `${uid}-hint`
  const supportId = `${uid}-support`
  const exportReasonId = `${uid}-export-reason`
  const nameRef = useRef<HTMLInputElement>(null)

  const [name, setName] = useState('')
  const [status, setStatus] = useState<VouchStatus | null>(null)
  const [checking, setChecking] = useState(true)
  const [statusProblem, setStatusProblem] = useState<StatusProblem | null>(null)
  const [busy, setBusy] = useState<Busy>(null)
  const [notice, setNotice] = useState<Notice | null>(null)

  const supported = useMemo(passkeysSupported, [])
  const secure = useMemo(secureContextOk, [])
  const verified = status?.verified === true
  const userLabel = typeof status?.user === 'string' && status.user.trim() ? status.user : undefined

  const refreshStatus = useCallback(async (): Promise<VouchStatus | null> => {
    setChecking(true)
    try {
      const latest = await vouchStatus()
      setStatus(latest)
      setStatusProblem(null)
      return latest
    } catch (error) {
      setStatus(null)
      if (error instanceof ApiError && error.status === 404) {
        setStatusProblem({
          text: 'The core has no passkey status route yet (404), so this build cannot verify a browser.',
          next: 'Quotes, materials and settings work the same without it. The check starts working when the API has the Vouch routes.',
        })
      } else {
        const message = error instanceof Error ? error.message : 'unknown error'
        setStatusProblem({
          text: `The status check failed (${message}), so this browser is treated as not verified.`,
          next: 'Reload the page to try again.',
        })
      }
      return null
    } finally {
      setChecking(false)
    }
  }, [])

  useEffect(() => {
    void refreshStatus()
  }, [refreshStatus])

  async function enrol() {
    setNotice(null)
    const who = name.trim()
    if (!who) {
      setNotice({
        kind: 'error',
        text: 'Enter a name first so the passkey has something to be linked to.',
        next: 'Type a name or work email, then choose “Enrol a passkey” again.',
      })
      nameRef.current?.focus()
      return
    }
    setBusy('register')
    try {
      const begin = await vouchRegisterBegin(who)
      const credential = await createPasskey(begin.publicKey)
      await vouchRegisterFinish(begin.sessionId, credentialToJSON(credential))
      const latest = await refreshStatus()
      if (latest?.verified) {
        setNotice({
          kind: 'ok',
          text: `Passkey enrolled for ${who}. This browser is verified, and bulk export is unlocked.`,
        })
      } else {
        setNotice({
          kind: 'info',
          text: 'The passkey was created, but the core does not report this browser as verified.',
          next: 'Reload to check again, or use “Sign in with a passkey”.',
        })
      }
    } catch (error) {
      setNotice(describeFailure(error, 'enrolment'))
    } finally {
      setBusy(null)
    }
  }

  async function signIn() {
    setNotice(null)
    const who = name.trim()
    if (!who) {
      setNotice({
        kind: 'error',
        text: 'Enter the name you enrolled with.',
        next: 'The name picks which passkey to ask your device for.',
      })
      nameRef.current?.focus()
      return
    }
    setBusy('login')
    try {
      const begin = await vouchLoginBegin(who)
      const credential = await getPasskey(begin.publicKey)
      await vouchLoginFinish(begin.sessionId, credentialToJSON(credential))
      const latest = await refreshStatus()
      if (latest?.verified) {
        const whoSignedIn = typeof latest.user === 'string' && latest.user.trim() ? latest.user : who
        setNotice({ kind: 'ok', text: `Signed in as ${whoSignedIn}. Bulk export is unlocked.` })
      } else {        setNotice({
          kind: 'info',
          text: 'The passkey was accepted, but the core does not report a verified session.',
          next: 'Try again, or reload and check the status above.',
        })
      }
    } catch (error) {
      setNotice(describeFailure(error, 'sign in'))
    } finally {
      setBusy(null)
    }
  }

  async function signOut() {
    setNotice(null)
    setBusy('logout')
    try {
      await vouchLogout()
      const latest = await refreshStatus()
      if (latest?.verified) {
        setNotice({
          kind: 'info',
          text: 'The core still reports this browser as verified.',
          next: 'Reload the page. If it persists, the session cookie was not cleared.',
        })
      } else {
        setNotice({
          kind: 'ok',
          text: 'Signed out. Bulk export is locked again; the passkey stays on your device.',
        })
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : 'unknown error'
      setNotice({ kind: 'error', text: `Could not sign out: ${message}.`, next: 'Try again in a moment.' })
    } finally {
      setBusy(null)
    }
  }

  async function download() {
    setNotice(null)
    setBusy('export')
    try {
      const file = await exportMaterials()
      saveFile(file)
      setNotice({ kind: 'ok', text: `Saved ${file.filename}.` })
    } catch (error) {
      if (error instanceof ApiError && error.status === 403) {
        setNotice({
          kind: 'error',
          text: 'The core refused the export: “verified client tier required”.',
          next: 'This browser has no verified session, or it expired. Enrol or sign in above, then export again.',
          action: { label: 'Go to enrolment', href: '#vouch-actions' },
        })
        await refreshStatus()
      } else if (error instanceof ApiError && error.status === 404) {
        setNotice({
          kind: 'error',
          text: 'The core has no bulk export route yet (404).',
          next: 'The catalog pages work the same. The export arrives with the Vouch routes.',
        })
      } else {
        const message = error instanceof Error ? error.message : 'unknown error'
        setNotice({ kind: 'error', text: `The export failed: ${message}.`, next: 'Try again in a moment.' })
      }
    } finally {
      setBusy(null)
    }
  }

  const pillLabel = checking
    ? 'Checking'
    : statusProblem
      ? 'Verification unknown'
      : verified
        ? 'Verified'
        : 'Not verified'

  const exportDisabled = busy !== null || checking || !verified
  const exportReason = checking
    ? 'Checking whether this browser is verified…'
    : statusProblem
      ? 'Locked: the core did not answer the verification check, so export stays locked.'
      : verified
        ? `Unlocked for this browser${userLabel ? ` (${userLabel})` : ''}.`
        : 'Locked: this browser is not verified. Enrol or sign in above, then export.'

  return (
    <section className="card vouch" id="verified-client" aria-labelledby="vouch-title">
      <div className="vouch-head">
        <div>
          <h2 id="vouch-title">Verified client</h2>
          <p className="small muted vouch-sub">Optional. Nothing is required to use Tradequote.</p>
        </div>
        <span className={verified ? 'vouch-pill verified' : 'vouch-pill'}>
          <span aria-hidden="true">{verified ? '✓' : checking ? '…' : '○'}</span>
          {pillLabel}
        </span>
      </div>

      <div className="vouch-explain">
        <div>
          <h3>What it does</h3>
          <ul>
            <li>
              This browser proves it is you with a passkey — the same Face ID, Touch ID or Windows Hello sign in
              you already use.
            </li>
            <li>It unlocks the bulk materials export. Nothing else in Tradequote needs it.</li>
            <li>The verified session lives in a cookie on this machine, not in an account somewhere else.</li>
          </ul>
        </div>
        <div>
          <h3>What it does not do</h3>
          <ul>
            <li>No password to create, remember or reset. The passkey stays in your device or password manager.</li>
            <li>No tracking, no analytics, no profile. Nothing leaves this machine.</li>
            <li>You can revoke it any time by signing out. The passkey itself stays with you.</li>
          </ul>
        </div>
      </div>
      <p className="small muted vouch-sub">
        Quotes, materials and settings work exactly the same whether or not this browser is verified.
      </p>

      <p className="vouch-status" role="status" aria-live="polite">
        {checking
          ? 'Checking this browser with the core…'
          : statusProblem
            ? statusProblem.text
            : verified
              ? `This browser is verified${userLabel ? ` as ${userLabel}` : ''}${
                  status?.tier ? ` · ${status.tier}` : ''
                }.`
              : 'This browser is not verified. Bulk export stays locked; everything else is unchanged.'}
      </p>
      {statusProblem && <p className="small muted vouch-sub">{statusProblem.next}</p>}

      <div className="vouch-actions" id="vouch-actions">
        <h3>Enrol or sign in</h3>
        <div className="vouch-field">
          <label htmlFor={nameId}>Name or work email</label>
          <input
            id={nameId}
            ref={nameRef}
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder="sam@northport.example"
            autoComplete="username"
            disabled={busy !== null}
            aria-describedby={hintId}
          />
          <p className="small muted vouch-hint" id={hintId}>
            Use the same name each time — it is how the passkey is matched to you.
          </p>
        </div>

        <div className="button-row">
          <button
            className="primary"
            onClick={() => void enrol()}
            disabled={!supported || busy !== null}
            aria-describedby={supported ? undefined : supportId}
          >
            {busy === 'register' ? 'Waiting for your passkey…' : 'Enrol a passkey'}
          </button>
          <button
            className="ghost"
            onClick={() => void signIn()}
            disabled={!supported || busy !== null}
            aria-describedby={supported ? undefined : supportId}
          >
            {busy === 'login' ? 'Waiting for your passkey…' : 'Sign in with a passkey'}
          </button>
          {verified && (
            <button className="ghost" onClick={() => void signOut()} disabled={busy !== null}>
              {busy === 'logout' ? 'Signing out…' : 'Sign out'}
            </button>
          )}
        </div>

        {!supported && (
          <p className="small vouch-warn" id={supportId}>
            This browser cannot use passkeys, so both buttons are off. Enrol from a current Chrome, Safari, Edge or
            Firefox on this computer — the rest of Tradequote is unaffected.
          </p>
        )}
        {supported && !secure && (
          <p className="small vouch-warn">
            Passkeys are blocked on this address. Open Tradequote over https, or on localhost, then reload.
          </p>
        )}
      </div>

      {notice && (
        <div
          className={notice.kind === 'error' ? 'banner error vouch-notice' : 'banner vouch-notice'}
          role={notice.kind === 'error' ? 'alert' : 'status'}
        >
          <p className="vouch-notice-text">{notice.text}</p>
          {notice.next && <p className="small vouch-notice-next">{notice.next}</p>}
          {notice.action && (
            <p className="small vouch-notice-next">
              <a
                className="link"
                href={notice.action.href}
                onClick={() => {
                  nameRef.current?.focus()
                }}
              >
                {notice.action.label}
              </a>
            </p>
          )}
        </div>
      )}

      <div className="vouch-export">
        <h3>Bulk export</h3>
        <p className="small muted vouch-sub">
          Downloads the whole catalog as JSON — every SKU, price, stock count and lead time. This is the one action
          that needs a verified browser.
        </p>
        <div className="button-row">
          <button
            className="ghost"
            onClick={() => void download()}
            disabled={exportDisabled}
            aria-describedby={exportReasonId}
          >
            {busy === 'export' ? 'Exporting…' : 'Export all materials'}
          </button>
        </div>
        <p className="small muted vouch-reason" id={exportReasonId}>
          {exportReason}
        </p>
        {!verified && !checking && !notice?.action && (
          <p className="small vouch-reason">
            <a
              className="link"
              href="#vouch-actions"
              onClick={() => {
                nameRef.current?.focus()
              }}
            >
              Go to enrolment
            </a>
          </p>
        )}
      </div>
    </section>
  )
}
