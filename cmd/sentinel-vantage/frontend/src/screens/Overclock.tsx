import { useEffect, useRef, useState, type KeyboardEvent } from 'react'
import {
  api,
  CoreError,
  gatedFeatureKeys,
  licenseExpired,
  licenseUnlocked,
  normaliseLicense,
  planName,
  type GatedFeatureKey,
  type LicenseStatus,
} from '../lib/api'
import type { CoreStatus } from '../lib/useCore'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardTitle } from '../components/ui/card'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from '../components/ui/dialog'
import { copyText } from '../lib/clipboard'
import { cn } from '../lib/utils'

/**
 * What the licence screen knows at any moment. Offline and a missing route are
 * separate states on purpose: "the core is not running" is not the same answer
 * as "this build cannot read a licence", and neither is proof of the plan.
 */
type LicenseState =
  | { state: 'checking' }
  | { state: 'offline' }
  | { state: 'ready'; license: LicenseStatus }
  | { state: 'unavailable' }
  | { state: 'failed'; message: string }

/**
 * How a rejected token failed. Expired and tampered are real problems with a
 * real licence (ember); malformed and wrong plan are paste or account mistakes
 * (ash). Each one gets its own word, title and next step, so the screen never
 * makes the user guess whether to renew or re-paste.
 */
type FailureKind =
  | 'expired'
  | 'tampered'
  | 'malformed'
  | 'plan'
  | 'inactive'
  | 'unavailable'
  | 'unreachable'
  | 'rejected'
  | 'core'

type ActivationProblem = {
  kind: FailureKind
  title: string
  /** The core's own sentence, verbatim. Empty when it never answered. */
  said: string
  hint: string
}

const FAILURE: Record<FailureKind, { word: string; tone: 'ember' | 'ash' }> = {
  expired: { word: 'expired', tone: 'ember' },
  tampered: { word: 'tampered', tone: 'ember' },
  malformed: { word: 'malformed', tone: 'ash' },
  plan: { word: 'wrong plan', tone: 'ash' },
  inactive: { word: 'not active', tone: 'ash' },
  unavailable: { word: 'unavailable', tone: 'ash' },
  unreachable: { word: 'no answer', tone: 'ash' },
  rejected: { word: 'rejected', tone: 'ember' },
  core: { word: 'core error', tone: 'ember' },
}

const GATED: Record<GatedFeatureKey, { name: string; what: string }> = {
  hosted_perimeter: {
    name: 'Hosted Perimeter',
    what: "Perimeter's detection ladder run for you — no binary to deploy, and every session scored server-side.",
  },
  nightscope: {
    name: 'Nightscope',
    what: 'A scheduled search for your Tripwire marks and lookalikes, with webhook alerts instead of a dashboard to remember. A 14-day local trial is available on the Nightscope screen.',
  },
  lineup: {
    name: 'Lineup',
    what: 'Your app and a suspected clone side by side, with an evidence pack and a draft notice you review before anything is sent.',
  },
  cloud_ai: {
    name: 'Cloud AI',
    what: 'Sentinel Cloud models for triage and drafting, without bringing your own key.',
  },
}

type PlanCard = {
  id: LicenseStatus['plan']
  name: string
  price: string
  big: boolean
  cadence: string
  summary: string
  includes: string[]
  note: string
}

const PLANS: PlanCard[] = [
  {
    id: 'free',
    name: 'Free',
    price: '$0',
    big: true,
    cadence: 'forever',
    summary: 'Everything that runs on this machine.',
    includes: [
      'Dragnet scans and fixes',
      'Maze honest files and decoys',
      'Tripwire canaries and watermarks',
      'Witness snapshots and verification',
      'AI with your own key or Ollama',
    ],
    note: 'No account and no expiry.',
  },
  {
    id: 'overclock',
    name: 'Overclock',
    price: '$9',
    big: true,
    cadence: '/ month',
    summary: 'Everything local, plus the four features that need a server.',
    includes: [
      'Everything in Free',
      'Hosted Perimeter',
      'Nightscope radar and webhook alerts',
      'Lineup evidence and draft notices',
      'Cloud AI without your own key',
    ],
    note: 'Students pay less: the Student card is the same features at a lower rate. No card is taken in this build.',
  },
  {
    id: 'student',
    name: 'Student',
    price: 'Student rate',
    big: false,
    cadence: '/ month',
    summary: 'The Overclock features for students.',
    includes: [
      'Everything in Overclock',
      'The same four server features',
      'A token marked as a student licence',
    ],
    note: 'The rate is agreed when a token is issued. This screen only checks the signature, plan and expiry.',
  },
]

/** Zone-free, human date for a real ISO stamp; an unreadable one is shown as-is. */
function stamp(iso: string) {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

/** True only for a readable expiry that has already gone by. */
function hasPassed(iso?: string) {
  if (!iso) return false
  const t = Date.parse(iso)
  return !Number.isNaN(t) && t <= Date.now()
}

function shortToken(token: string) {
  return token.length > 34 ? `${token.slice(0, 18)}…${token.slice(-10)}` : token
}

/**
 * The core sends one sentence for every rejection. Its wording is shown
 * verbatim; these words only decide which next step to put under it.
 * Expired first, so "expired token for a student plan" renews, not re-pastes.
 */
function classifyRejection(said: string, status: number): ActivationProblem {
  const text = said.toLowerCase()
  const has = (pattern: RegExp) => pattern.test(text)
  const fallback = said || `The core answered ${status}.`

  if (has(/expir|renew|lapse|out of date/)) {
    return {
      kind: 'expired',
      title: 'This licence has expired',
      said: fallback,
      hint: 'Renew and paste the new token. Re-pasting this one will not help.',
    }
  }

  if (has(/plan|tier/) && has(/\bnot\b|wrong|mismatch|unsupport|unexpected|differ/)) {
    return {
      kind: 'plan',
      title: 'This token is for a different plan',
      said: fallback,
      hint: 'Only Overclock and Student unlock the four features. Paste the token from the upgrade email.',
    }
  }

  if (has(/signature|tamper|forg|checksum|signing key|verif/)) {
    return {
      kind: 'tampered',
      title: 'The signature does not verify',
      said: fallback,
      hint: 'The token was edited or was issued under another key. Paste it exactly as it arrived — do not retype it.',
    }
  }

  if (has(/malform|format|parse|decode|base64|json|syntax|truncat|invalid|empty|too short|no token/)) {
    return {
      kind: 'malformed',
      title: 'This does not look like a licence token',
      said: fallback,
      hint: 'Paste the whole token from the email — it is one long line, and a missing tail is enough to fail.',
    }
  }

  return {
    kind: 'rejected',
    title: 'The core rejected this token',
    said: fallback,
    hint: "The core's own wording is above. Nothing changed on this machine.",
  }
}

function readActivationProblem(e: unknown): ActivationProblem {
  if (e instanceof CoreError) {
    const said = e.message.trim()
    if (e.status === 404 || e.status === 501) {
      return {
        kind: 'unavailable',
        title: 'The licence routes are not in this core build yet',
        said,
        hint: 'They start working once the Go side ships them. Nothing was changed on this machine.',
      }
    }
    if (e.status >= 400 && e.status < 500) return classifyRejection(said, e.status)
    return {
      kind: 'core',
      title: 'The core could not check the token',
      said: said || `The core answered ${e.status}.`,
      hint: 'Nothing changed on this machine. Try again once the core settles.',
    }
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return {
    kind: 'unreachable',
    title: 'The core did not answer',
    said,
    hint: 'The token is checked by the core on this machine. Make sure Vantage is running, then try again.',
  }
}

/** The core verified a token but still reports the licence inactive. */
function inactiveProblem(license: LicenseStatus): ActivationProblem {
  return {
    kind: 'inactive',
    title: 'The token verifies, but the licence is not active',
    said: `The core reports ${planName(license.plan)}${
      license.expires ? `, expiring ${stamp(license.expires)}` : ''
    }, active false.`,
    hint: hasPassed(license.expires)
      ? 'That expiry has passed. Renew and paste the new token.'
      : 'Nothing was unlocked. Check this token with whoever issued it.',
  }
}

export function Overclock({ status }: { status: CoreStatus }) {
  const [state, setState] = useState<LicenseState>({ state: 'checking' })
  const [reload, setReload] = useState(0)
  const [token, setToken] = useState('')
  const [activating, setActivating] = useState(false)
  const [activationProblem, setActivationProblem] = useState<ActivationProblem | null>(null)
  /** The token that just activated, shown truncated for this visit only. */
  const [sessionToken, setSessionToken] = useState<string | null>(null)
  const [confirmOpen, setConfirmOpen] = useState(false)
  const [deactivating, setDeactivating] = useState(false)
  const [deactivateProblem, setDeactivateProblem] = useState<ActivationProblem | null>(null)
  /** One sentence per action for screen readers; the visible panels say the rest. */
  const [announcement, setAnnouncement] = useState('')

  const loadSeq = useRef(0)

  // Read the licence when the core comes up. No polling: the licence changes
  // only when the user activates or removes it, and both write this state.
  useEffect(() => {
    const mine = ++loadSeq.current
    if (status === 'connecting') {
      setState({ state: 'checking' })
      return
    }
    if (status === 'offline') {
      setState({ state: 'offline' })
      return
    }

    setState({ state: 'checking' })
    api
      .license()
      .then((raw) => {
        if (mine === loadSeq.current) setState({ state: 'ready', license: normaliseLicense(raw) })
      })
      .catch((e) => {
        if (mine !== loadSeq.current) return
        if (e instanceof CoreError && (e.status === 404 || e.status === 501)) {
          setState({ state: 'unavailable' })
          return
        }
        const message = e instanceof Error ? e.message.trim() : ''
        setState({ state: 'failed', message: message || 'The core did not answer.' })
      })

    return () => {
      loadSeq.current++
    }
  }, [status, reload])

  const license = state.state === 'ready' ? state.license : null
  const routeMissing = state.state === 'unavailable'
  const online = status === 'online'
  const paidActive = Boolean(license && license.active && license.plan !== 'free')

  const tokenDisabled = !online || routeMissing || state.state === 'checking' || activating

  const activationBlocked =
    status === 'connecting'
      ? 'Waiting for the core to come up.'
      : !online
        ? 'The core is offline. The token is checked by the core on this machine, so activation needs it running.'
        : routeMissing
          ? 'This core build has no licence routes yet.'
          : state.state === 'checking'
            ? 'Reading the licence already on this machine…'
            : !token.trim()
              ? 'Paste a token to activate.'
              : null

  const describedBy =
    [
      activationProblem ? 'overclock-activate-error' : null,
      activationBlocked ? 'overclock-activate-why' : null,
    ]
      .filter(Boolean)
      .join(' ') || undefined

  async function activate() {
    const trimmed = token.trim()
    if (!trimmed || activating || activationBlocked) return
    setActivating(true)
    setActivationProblem(null)
    setAnnouncement('Checking the token against the key in this build. Nothing leaves this machine.')
    try {
      const raw = await api.activateLicense(trimmed)
      const next = normaliseLicense(raw)
      setState({ state: 'ready', license: next })
      setSessionToken(next.plan === 'free' ? null : trimmed)
      setToken('')

      if (next.active && next.plan !== 'free') {
        const when = next.expires ? ` Expires ${stamp(next.expires)}.` : ''
        setAnnouncement(
          `${planName(next.plan)} activated. ${next.unlocked.length} of ${gatedFeatureKeys.length} server features unlocked.${when}`,
        )
      } else if (next.plan !== 'free') {
        const problem = inactiveProblem(next)
        setActivationProblem(problem)
        setAnnouncement(`${problem.title}. ${problem.hint}`)
      } else {
        const problem: ActivationProblem = {
          kind: 'rejected',
          title: 'The core accepted the token as Free',
          said: 'The core reports plan Free, so nothing was unlocked.',
          hint: 'Paste an Overclock or Student token. Nothing was unlocked by this one.',
        }
        setActivationProblem(problem)
        setAnnouncement(`${problem.title}. ${problem.hint}`)
      }
    } catch (e) {
      const problem = readActivationProblem(e)
      setActivationProblem(problem)
      setAnnouncement(`Activation failed. ${problem.title}. ${problem.hint}`)
    } finally {
      setActivating(false)
    }
  }

  async function deactivate() {
    if (deactivating) return
    setDeactivating(true)
    setDeactivateProblem(null)
    setAnnouncement('Removing the licence from this machine…')
    try {
      const raw = await api.deactivateLicense()
      setState({ state: 'ready', license: normaliseLicense(raw) })
      setSessionToken(null)
      setToken('')
      setActivationProblem(null)
      setConfirmOpen(false)
      setAnnouncement('Licence removed. Vantage is on Free; the four server features are locked again.')
    } catch (e) {
      const problem = readActivationProblem(e)
      setDeactivateProblem(problem)
      setAnnouncement(`Could not deactivate. ${problem.title}. ${problem.hint}`)
    } finally {
      setDeactivating(false)
    }
  }

  function onTokenKey(e: KeyboardEvent<HTMLTextAreaElement>) {
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
      e.preventDefault()
      void activate()
    }
  }

  return (
    <>
      <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
        <div className="max-w-2xl">
          <h1 className="text-xl font-semibold">Overclock</h1>
          <p className="mt-1 text-sm text-ash">
            The paid tier: hosted Perimeter, Nightscope, Lineup and cloud AI — the parts that need
            Sentinel's servers. Everything local stays free.
          </p>
        </div>
        <div className="flex flex-col items-end gap-1">
          <PlanBadge state={state} />
          <span className="text-[11px] text-ash">current plan</span>
        </div>
      </div>

      <p role="status" className="sr-only">
        {announcement}
      </p>

      {status === 'offline' && (
        <div className="mb-5 rounded-md border border-seam bg-basalt px-4 py-3 text-sm text-ash">
          <span className="font-medium text-ivory">Vantage core is not running.</span> The licence
          lives in the core's store on <code className="font-mono text-ivory">:7710</code>; start it
          with <code className="font-mono text-ivory">make dev</code> and this screen fills in.
          Tokens are checked by the core on this machine, so the check needs the core — not the
          internet.
        </div>
      )}

      {status === 'connecting' && (
        <p role="status" className="mb-5 text-sm text-ash">
          Waiting for the core on <code className="font-mono text-ivory">:7710</code>…
        </p>
      )}

      {online && routeMissing && (
        <div className="mb-5 rounded-md border border-seam bg-basalt px-4 py-3 text-sm text-ash">
          <span className="font-medium text-ivory">
            This core build has no licence routes yet.
          </span>{' '}
          Activation and deactivation start working once the Go side ships them. The plans below
          are what this build is meant to unlock; nothing here pretends it already works.
        </div>
      )}

      {state.state === 'failed' && (
        <div
          role="alert"
          className="mb-5 flex flex-wrap items-start justify-between gap-3 rounded-md border border-ember/40 bg-basalt px-4 py-3"
        >
          <div>
            <p className="text-sm text-ember">The core did not answer the licence route.</p>
            <p className="mt-1 break-all font-mono text-[11px] text-ash">{state.message}</p>
          </div>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => setReload((n) => n + 1)}
          >
            Try again
          </Button>
        </div>
      )}

      {online && state.state === 'checking' && (
        <p role="status" className="mb-5 text-sm text-ash">
          Reading the licence from the core…
        </p>
      )}

      {state.state === 'ready' && (
        <LicenceCard
          license={state.license}
          sessionToken={sessionToken}
          online={online}
          onDeactivate={() => setConfirmOpen(true)}
        />
      )}

      <section aria-labelledby="overclock-activate" className="mb-8">
        <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2">
          <h2 id="overclock-activate" className="text-[11px] uppercase tracking-widest text-ash">
            Activate
          </h2>
          <span className="text-[11px] text-ash">Checked on this machine, not by a server.</span>
        </div>

        <Card>
          <div className="flex flex-col gap-3">
            <div>
              <label htmlFor="overclock-token" className="text-sm text-ivory">
                Licence token
              </label>
              <p className="mt-0.5 text-[11px] leading-snug text-ash">
                {paidActive
                  ? 'Pasting a new token replaces the licence on this machine.'
                  : 'One long line from your licence email. Paste it whole — a missing tail is enough to fail.'}
              </p>
            </div>

            <textarea
              id="overclock-token"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              onKeyDown={onTokenKey}
              disabled={tokenDisabled}
              rows={3}
              spellCheck={false}
              autoCapitalize="off"
              autoCorrect="off"
              placeholder="Paste the token you were sent"
              aria-describedby={describedBy}
              className={cn(
                'scroll-thin w-full resize-y rounded-md border bg-void/70 px-3 py-2 font-mono text-[11px] leading-relaxed text-ivory placeholder:text-ash',
                'focus-visible:border-gold disabled:opacity-50',
                activationProblem && FAILURE[activationProblem.kind].tone === 'ember'
                  ? 'border-ember/50'
                  : 'border-seam',
              )}
            />

            {activationProblem && (
              <ProblemAlert problem={activationProblem} id="overclock-activate-error" />
            )}

            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="text-[11px] text-ash">⌘↵ or Ctrl↵ activates.</span>
              <Button
                type="button"
                variant="primary"
                onClick={() => void activate()}
                disabled={activationBlocked !== null || activating}
                aria-describedby={activationBlocked ? 'overclock-activate-why' : undefined}
              >
                {activating ? 'Activating…' : 'Activate'}
              </Button>
            </div>

            {activationBlocked && (
              <p
                id="overclock-activate-why"
                className="text-right text-[11px] leading-snug text-ash"
              >
                {activationBlocked}
              </p>
            )}
          </div>
        </Card>
      </section>

      <GatedFeatures license={license} />
      <Pricing license={license} />

      <Dialog
        open={confirmOpen}
        onOpenChange={(open) => {
          setConfirmOpen(open)
          if (!open) setDeactivateProblem(null)
        }}
      >
        <DialogContent aria-describedby="overclock-deactivate-desc">
          <DialogTitle>Deactivate this licence?</DialogTitle>
          <DialogDescription id="overclock-deactivate-desc">
            The four server features lock again and Vantage goes back to Free. Dragnet, Maze files,
            Tripwire and Witness keep working. The licence is not cancelled — you can paste the same
            token back later.
          </DialogDescription>

          {deactivateProblem && (
            <div className="mt-4">
              <ProblemAlert problem={deactivateProblem} />
            </div>
          )}

          <div className="mt-5 flex flex-wrap items-center justify-end gap-2">
            <DialogClose asChild>
              <Button type="button" variant="ghost" disabled={deactivating}>
                Keep licence
              </Button>
            </DialogClose>
            <Button
              type="button"
              variant="secondary"
              onClick={() => void deactivate()}
              disabled={deactivating || !online}
              aria-describedby={!online ? 'overclock-deactivate-why' : undefined}
            >
              {deactivating ? 'Deactivating…' : 'Deactivate'}
            </Button>
          </div>

          {!online && (
            <p id="overclock-deactivate-why" className="mt-2 text-right text-[11px] text-ash">
              The core is offline, so the licence cannot be removed.
            </p>
          )}
        </DialogContent>
      </Dialog>
    </>
  )
}

/** The plan as a word first: Free ash, paid gold, expired ember. Never colour alone. */
function PlanBadge({ state }: { state: LicenseState }) {
  if (state.state === 'ready') {
    const l = state.license
    if (licenseExpired(l)) {
      return hasPassed(l.expires) ? (
        <Badge tone="ember">Expired</Badge>
      ) : (
        <Badge tone="ash">Not active</Badge>
      )
    }
    if (l.active && l.plan !== 'free') return <Badge tone="gold">{planName(l.plan)}</Badge>
    return <Badge tone="ash">Free</Badge>
  }
  if (state.state === 'checking') return <Badge tone="ash">Checking</Badge>
  return <Badge tone="ash">Unknown</Badge>
}

function LicenceCard({
  license,
  sessionToken,
  online,
  onDeactivate,
}: {
  license: LicenseStatus
  sessionToken: string | null
  online: boolean
  onDeactivate: () => void
}) {
  const inactive = licenseExpired(license)

  if (license.active && license.plan !== 'free') {
    return (
      <Card className="mb-5 border-verdigris/40">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <span aria-hidden className="text-verdigris">
                <CheckMark />
              </span>
              <CardTitle className="text-base">{planName(license.plan)} is active</CardTitle>
            </div>
            <p className="mt-1 text-sm leading-snug text-verdigris">
              The licence is verified on this machine with a key built into Vantage — offline, with
              no check against our servers.
            </p>
          </div>
          <Badge tone="verdigris">Active</Badge>
        </div>

        <LicenseDetails license={license} />

        {sessionToken && (
          <>
            <div className="mt-3 flex flex-wrap items-center gap-2 rounded border border-seam bg-void/60 px-3 py-2">
              <span className="text-[10px] uppercase tracking-widest text-ash">Token</span>
              <code
                className="min-w-0 flex-1 truncate font-mono text-[11px] text-ivory"
                title={sessionToken}
              >
                {shortToken(sessionToken)}
              </code>
              <CopyToken text={sessionToken} />
            </div>
            <p className="mt-1 text-[11px] text-ash">
              Shown for this visit only; reopen the app and the token is not displayed again.
            </p>
          </>
        )}

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-seam pt-3">
          <p className="max-w-xl text-[11px] leading-snug text-ash">
            Removing the licence here locks the four server features again. Local tools keep working,
            and the same token can be pasted back.
          </p>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={onDeactivate}
            disabled={!online}
            aria-describedby={!online ? 'overclock-card-deactivate-why' : undefined}
          >
            Deactivate
          </Button>
        </div>
        {!online && (
          <p id="overclock-card-deactivate-why" className="mt-1 text-right text-[11px] text-ash">
            The core is offline, so the licence cannot be removed.
          </p>
        )}
      </Card>
    )
  }

  if (inactive) {
    const past = hasPassed(license.expires)
    return (
      <Card className={cn('mb-5', past ? 'border-ember/40' : 'border-seam')}>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <span aria-hidden className={past ? 'text-ember' : 'text-ash'}>
                <AlertMark />
              </span>
              <CardTitle className="text-base">
                {past
                  ? `This ${planName(license.plan)} licence has expired`
                  : `This ${planName(license.plan)} licence is not active`}
              </CardTitle>
            </div>
            <p className={cn('mt-1 text-sm leading-snug', past ? 'text-ember' : 'text-ash')}>
              {past
                ? 'The expiry has passed, so the four server features are locked again. Nothing on this machine was deleted.'
                : 'The core will not unlock the four server features with this token. Nothing on this machine was deleted.'}
            </p>
          </div>
          <Badge tone={past ? 'ember' : 'ash'}>{past ? 'Expired' : 'Not active'}</Badge>
        </div>

        <LicenseDetails license={license} />

        <div className="mt-4 border-t border-seam pt-3">
          <p className="text-[11px] leading-snug text-ash">
            {past
              ? 'Renew and paste the new token below; re-pasting this one will not help. Local tools are unaffected.'
              : 'Paste a current token below to unlock the four features again. Local tools are unaffected.'}
          </p>
        </div>
      </Card>
    )
  }

  return (
    <Card className="mb-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <CardTitle className="text-base">No paid licence on this machine</CardTitle>
          <p className="mt-1 text-sm text-ash">
            Vantage is on Free. Dragnet, Maze files, Tripwire and Witness all run locally and stay
            on.
          </p>
        </div>
        <Badge tone="ash">Free</Badge>
      </div>
      <p className="mt-3 max-w-2xl text-xs leading-snug text-ash">
        The four features below need Sentinel's servers; they unlock when you activate a token.
        Nothing is broken or hidden — the local tools are the whole free product.
      </p>
    </Card>
  )
}

function LicenseDetails({ license }: { license: LicenseStatus }) {
  return (
    <dl className="mt-4 grid gap-x-8 gap-y-2 text-sm sm:grid-cols-2">
      <div className="flex items-baseline justify-between gap-4 border-b border-seam/60 pb-2">
        <dt className="text-ash">Plan</dt>
        <dd className="text-ivory">{planName(license.plan)}</dd>
      </div>
      <div className="flex items-baseline justify-between gap-4 border-b border-seam/60 pb-2">
        <dt className="text-ash">Email</dt>
        <dd className="min-w-0 truncate text-ivory" title={license.email}>
          {license.email ?? <span className="text-ash">not on the token</span>}
        </dd>
      </div>
      <div className="flex items-baseline justify-between gap-4 border-b border-seam/60 pb-2">
        <dt className="text-ash">Expires</dt>
        <dd>
          {license.expires ? (
            <time dateTime={license.expires} className="font-mono text-xs text-ivory">
              {stamp(license.expires)}
            </time>
          ) : (
            <span className="text-ash">no expiry on the token</span>
          )}
        </dd>
      </div>
    </dl>
  )
}

function GatedFeatures({ license }: { license: LicenseStatus | null }) {
  const unlocked = license
    ? gatedFeatureKeys.filter((key) => licenseUnlocked(license, key)).length
    : 0
  const summary = !license
    ? 'The core has not answered, so none of these is marked locked or unlocked yet.'
    : license.active && license.plan !== 'free'
      ? `${unlocked} of ${gatedFeatureKeys.length} unlocked by your ${planName(license.plan)} licence.`
      : licenseExpired(license)
        ? 'All four are locked because this licence is no longer active. The local tools are unaffected.'
        : "All four are locked on Free. They run on Sentinel's servers; the local tools never do."

  return (
    <section aria-labelledby="overclock-gated" className="mb-8">
      <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="overclock-gated" className="text-[11px] uppercase tracking-widest text-ash">
          Server features ·{' '}
          {license ? `${unlocked} of ${gatedFeatureKeys.length} unlocked` : 'state unknown'}
        </h2>
        <span className="text-[11px] text-ash">
          Server-side work, which is what the licence pays for.
        </span>
      </div>

      <ul className="grid gap-3 sm:grid-cols-2">
        {gatedFeatureKeys.map((key) => {
          const feature = GATED[key]
          const lock = !license
            ? 'unknown'
            : licenseUnlocked(license, key)
              ? 'unlocked'
              : 'locked'
          return (
            <li key={key}>
              <Card className="h-full">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex min-w-0 items-start gap-2">
                    <span
                      aria-hidden
                      className={cn('mt-0.5', lock === 'unlocked' ? 'text-verdigris' : 'text-ash')}
                    >
                      {lock === 'unknown' ? <UnknownMark /> : <LockMark open={lock === 'unlocked'} />}
                    </span>
                    <div className="min-w-0">
                      <h3 className="text-sm font-medium text-ivory">{feature.name}</h3>
                      <p className="mt-1 text-xs leading-snug text-ash">{feature.what}</p>
                    </div>
                  </div>
                  <Badge tone={lock === 'unlocked' ? 'verdigris' : 'ash'}>
                    {lock === 'unlocked' ? 'Unlocked' : lock === 'locked' ? 'Locked' : 'Unknown'}
                  </Badge>
                </div>
              </Card>
            </li>
          )
        })}
      </ul>

      <p className="mt-2 text-[11px] leading-snug text-ash">{summary}</p>
    </section>
  )
}

function Pricing({ license }: { license: LicenseStatus | null }) {
  return (
    <section aria-labelledby="overclock-pricing" className="mb-2">
      <div className="mb-2">
        <h2 id="overclock-pricing" className="text-[11px] uppercase tracking-widest text-ash">
          Plans
        </h2>
        <p className="mt-1 max-w-2xl text-xs leading-snug text-ash">
          This build takes no payments and there is no checkout here. Licences are issued by hand;
          the token you are sent is what the screen above verifies.
        </p>
      </div>

      <ul className="grid gap-3 lg:grid-cols-3">
        {PLANS.map((plan) => (
          <li key={plan.id}>
            <Card className="flex h-full flex-col">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-ivory">{plan.name}</h3>
                <PlanMarker license={license} plan={plan.id} />
              </div>

              <p className="mt-2 flex flex-wrap items-baseline gap-1.5">
                {plan.big ? (
                  <span className="font-display text-2xl text-ivory">{plan.price}</span>
                ) : (
                  <span className="text-sm font-medium text-ivory">{plan.price}</span>
                )}
                <span className="text-[11px] text-ash">{plan.cadence}</span>
              </p>

              <p className="mt-1 text-xs leading-snug text-ash">{plan.summary}</p>

              <ul className="mt-3 flex-1 space-y-1.5 text-xs text-ash">
                {plan.includes.map((item) => (
                  <li key={item} className="flex gap-2">
                    <span aria-hidden className="mt-0.5 shrink-0 text-verdigris">
                      <CheckMark small />
                    </span>
                    <span>{item}</span>
                  </li>
                ))}
              </ul>

              <p className="mt-3 border-t border-seam pt-2 text-[11px] leading-snug text-ash">
                {plan.note}
              </p>
            </Card>
          </li>
        ))}
      </ul>
    </section>
  )
}

function PlanMarker({
  license,
  plan,
}: {
  license: LicenseStatus | null
  plan: LicenseStatus['plan']
}) {
  if (!license || license.plan !== plan) return null
  if (plan === 'free') return <Badge tone="ash">your plan</Badge>
  if (license.active) return <Badge tone="gold">your plan</Badge>
  if (hasPassed(license.expires)) return <Badge tone="ember">expired</Badge>
  return <Badge tone="ash">not active</Badge>
}

/** A rejection: ember when a real licence is expired or tampered, ash for paste mistakes. */
function ProblemAlert({ problem, id }: { problem: ActivationProblem; id?: string }) {
  const { word, tone } = FAILURE[problem.kind]
  const ember = tone === 'ember'
  return (
    <div
      id={id}
      role="alert"
      className={cn(
        'rounded-md border px-3 py-2.5',
        ember ? 'border-ember/40 bg-void' : 'border-seam bg-void/60',
      )}
    >
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={tone}>{word}</Badge>
        <p className={cn('text-sm font-medium', ember ? 'text-ember' : 'text-ivory')}>
          {problem.title}
        </p>
      </div>
      {problem.said && (
        <p className="mt-1 break-words text-xs leading-snug text-ash">
          The core said: <span className="text-ivory/90">"{problem.said}"</span>
        </p>
      )}
      <p className="mt-1 text-xs leading-snug text-ash">{problem.hint}</p>
    </div>
  )
}

function CopyToken({ text }: { text: string }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  const timer = useRef<number | undefined>(undefined)

  useEffect(
    () => () => {
      if (timer.current) window.clearTimeout(timer.current)
    },
    [],
  )

  async function copy() {
    const ok = await copyText(text)
    if (timer.current) window.clearTimeout(timer.current)
    setState(ok ? 'copied' : 'failed')
    timer.current = window.setTimeout(() => setState('idle'), 3000)
  }

  return (
    <span className="flex items-center gap-2">
      <Button
        type="button"
        variant="ghost"
        size="sm"
        className="h-7 px-2 text-[11px]"
        onClick={() => void copy()}
      >
        Copy
        <span className="sr-only"> licence token</span>
      </Button>
      <span
        role="status"
        aria-live="polite"
        className={cn('text-[11px]', state === 'failed' ? 'text-ember' : 'text-verdigris')}
      >
        {state === 'copied'
          ? 'Copied'
          : state === 'failed'
            ? 'Copy failed — select the text instead.'
            : ''}
      </span>
    </span>
  )
}

function CheckMark({ small = false }: { small?: boolean }) {
  return (
    <svg
      viewBox="0 0 16 16"
      className={small ? 'size-3' : 'size-4'}
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      aria-hidden="true"
    >
      <path d="M3 8.5 6.2 12 13 4.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

function LockMark({ open }: { open: boolean }) {
  return (
    <svg
      viewBox="0 0 16 16"
      className="size-3.5"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.4"
      aria-hidden="true"
    >
      <rect x="3.5" y="7" width="9" height="6" rx="1.2" />
      {open ? (
        <path d="M5.5 7V5.2a2.5 2.5 0 0 1 4.9-.7" strokeLinecap="round" />
      ) : (
        <path d="M5.5 7V5.2a2.5 2.5 0 0 1 5 0V7" strokeLinecap="round" />
      )}
    </svg>
  )
}

function UnknownMark() {
  return (
    <svg
      viewBox="0 0 16 16"
      className="size-3.5"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.4"
      aria-hidden="true"
    >
      <circle cx="8" cy="8" r="5.5" />
      <path d="M6.4 6.2a1.7 1.7 0 0 1 3.3.5c0 1.2-1.7 1.2-1.7 2.5" strokeLinecap="round" />
      <path d="M8 11.6v.01" strokeLinecap="round" />
    </svg>
  )
}

function AlertMark() {
  return (
    <svg
      viewBox="0 0 16 16"
      className="size-4"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      aria-hidden="true"
    >
      <path d="M8 2.5 14.5 13.5h-13L8 2.5Z" strokeLinejoin="round" />
      <path d="M8 6.2v3.4" strokeLinecap="round" />
      <path d="M8 11.9v.01" strokeLinecap="round" />
    </svg>
  )
}
