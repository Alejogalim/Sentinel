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
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'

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
    <Card id="verified-client" aria-labelledby="vouch-title">
      <CardHeader>
        <CardTitle id="vouch-title">Verified client</CardTitle>
        <CardDescription>Optional. Nothing is required to use Tradequote.</CardDescription>
        <CardAction>
          <Badge variant={verified ? 'default' : 'outline'} className="gap-1.5">
            <span aria-hidden="true">{verified ? '✓' : checking ? '…' : '○'}</span>
            {pillLabel}
          </Badge>
        </CardAction>
      </CardHeader>
      <CardContent className="grid gap-6">
        <div className="grid gap-6 md:grid-cols-2">
          <div className="grid content-start gap-2">
            <h3 className="text-base font-medium">What it does</h3>
            <ul className="grid list-disc gap-2 pl-5 text-sm">
              <li>
                This browser proves it is you with a passkey — the same Face ID, Touch ID or Windows Hello sign in
                you already use.
              </li>
              <li>It unlocks the bulk materials export. Nothing else in Tradequote needs it.</li>
              <li>The verified session lives in a cookie on this machine, not in an account somewhere else.</li>
            </ul>
          </div>
          <div className="grid content-start gap-2">
            <h3 className="text-base font-medium">What it does not do</h3>
            <ul className="grid list-disc gap-2 pl-5 text-sm">
              <li>No password to create, remember or reset. The passkey stays in your device or password manager.</li>
              <li>No tracking, no analytics, no profile. Nothing leaves this machine.</li>
              <li>You can revoke it any time by signing out. The passkey itself stays with you.</li>
            </ul>
          </div>
        </div>
        <p className="text-sm text-muted-foreground">
          Quotes, materials and settings work exactly the same whether or not this browser is verified.
        </p>

        <p className="text-sm" role="status" aria-live="polite">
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
        {statusProblem && <p className="text-sm text-muted-foreground">{statusProblem.next}</p>}

        <div id="vouch-actions" className="grid scroll-mt-24 gap-4 border-t border-border pt-6">
          <h3 className="text-base font-medium">Enrol or sign in</h3>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor={nameId}>Name or work email</FieldLabel>
              <Input
                id={nameId}
                ref={nameRef}
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder="sam@northport.example"
                autoComplete="username"
                disabled={busy !== null}
                aria-describedby={hintId}
              />
              <FieldDescription id={hintId}>
                Use the same name each time — it is how the passkey is matched to you.
              </FieldDescription>
            </Field>
          </FieldGroup>

          <div className="flex flex-wrap gap-2">
            <Button
              onClick={() => void enrol()}
              disabled={!supported || busy !== null}
              aria-describedby={supported ? undefined : supportId}
            >
              {busy === 'register' ? 'Waiting for your passkey…' : 'Enrol a passkey'}
            </Button>
            <Button
              variant="outline"
              onClick={() => void signIn()}
              disabled={!supported || busy !== null}
              aria-describedby={supported ? undefined : supportId}
            >
              {busy === 'login' ? 'Waiting for your passkey…' : 'Sign in with a passkey'}
            </Button>
            {verified && (
              <Button variant="ghost" onClick={() => void signOut()} disabled={busy !== null}>
                {busy === 'logout' ? 'Signing out…' : 'Sign out'}
              </Button>
            )}
          </div>

          {!supported && (
            <Alert role="note" id={supportId}>
              <AlertDescription>
                This browser cannot use passkeys, so both buttons are off. Enrol from a current Chrome, Safari, Edge or
                Firefox on this computer — the rest of Tradequote is unaffected.
              </AlertDescription>
            </Alert>
          )}
          {supported && !secure && (
            <Alert role="note">
              <AlertDescription>
                Passkeys are blocked on this address. Open Tradequote over https, or on localhost, then reload.
              </AlertDescription>
            </Alert>
          )}
        </div>

        {notice && (
          <Alert
            variant={notice.kind === 'error' ? 'destructive' : 'default'}
            role={notice.kind === 'error' ? 'alert' : 'status'}
          >
            <AlertDescription className="grid gap-1">
              <p>{notice.text}</p>
              {notice.next && <p className="text-muted-foreground">{notice.next}</p>}
              {notice.action && (
                <p>
                  <a
                    className="font-medium text-primary underline underline-offset-4"
                    href={notice.action.href}
                    onClick={() => {
                      nameRef.current?.focus()
                    }}
                  >
                    {notice.action.label}
                  </a>
                </p>
              )}
            </AlertDescription>
          </Alert>
        )}

        <div className="grid gap-4 border-t border-border pt-6">
          <h3 className="text-base font-medium">Bulk export</h3>
          <p className="text-sm text-muted-foreground">
            Downloads the whole catalog as JSON — every SKU, price, stock count and lead time. This is the one action
            that needs a verified browser.
          </p>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <Button
              variant="outline"
              onClick={() => void download()}
              disabled={exportDisabled}
              aria-describedby={exportReasonId}
            >
              {busy === 'export' ? 'Exporting…' : 'Export all materials'}
            </Button>
          </div>
          <p className="text-sm text-muted-foreground" id={exportReasonId}>
            {exportReason}
          </p>
          {!verified && !checking && !notice?.action && (
            <p className="text-sm">
              <a
                className="font-medium text-primary underline underline-offset-4"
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
      </CardContent>
    </Card>
  )
}
