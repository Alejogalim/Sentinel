import { Check, Copy } from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Select } from '../components/ui/select'
import { Card, CardBody, CardHeader, CardTitle } from '../components/ui/card'
import type { AIProviderKind, AISettingsUpdate, Settings as SettingsBody } from '../lib/api'
import { copyText } from '../lib/clipboard'
import type { CoreStatus } from '../lib/useCore'
import type { EventsStatus } from '../lib/useEvents'
import { providerLabel, useAIStatus, type AIAvailability } from '../lib/useAIStatus'
import { useSettings } from '../lib/useSettings'
import { cn } from '../lib/utils'

const inputClass =
  'h-9 w-full border border-seam bg-transparent px-3 text-[13px] text-ivory placeholder:text-ash'

const providerOptions: { id: AIProviderKind; name: string; blurb: string }[] = [
  {
    id: 'cloud',
    name: 'Sentinel Cloud',
    blurb: 'Models hosted by Sentinel. You review the redacted snippets before anything is sent.',
  },
  {
    id: 'byo',
    name: 'Your own key',
    blurb: 'Point it at any OpenAI-compatible API you already pay for.',
  },
  {
    id: 'ollama',
    name: 'Ollama',
    blurb: 'Models running on this machine. Nothing leaves it.',
  },
]

type Mode = 'simple' | 'advanced'

export function Settings({
  status,
  version,
  events,
  eventCount,
  mode,
  onRestartSetup,
}: {
  status: CoreStatus
  version?: string
  events: EventsStatus
  eventCount: number
  mode: Mode
  onRestartSetup?: () => void
}) {
  const online = status === 'online'
  const ai = useAIStatus(status)
  const [copied, setCopied] = useState(false)
  const timer = useRef<number | undefined>(undefined)

  const diagnostics = [
    `core: ${online ? `online ${version ?? ''}`.trim() : 'offline'}`,
    'endpoint: http://localhost:7710',
    `events: ${events} · ${eventCount} received`,
    'perimeter proxy: http://localhost:8000',
    'perimeter admin: http://localhost:7701',
    'nucleus: http://localhost:7700',
    `ai: ${
      ai.state === 'ready'
        ? `${ai.ai.provider} ${ai.ai.model} (${ai.ai.local ? 'local' : 'cloud'})`
        : ai.state === 'checking'
          ? 'checking'
          : ai.message
    }`,
  ].join('\n')

  async function copyDiagnostics() {
    const ok = await copyText(diagnostics)
    setCopied(ok)
    if (timer.current) window.clearTimeout(timer.current)
    timer.current = window.setTimeout(() => setCopied(false), 1600)
  }

  const groups: { title: string; note: string; rows: [string, string][] }[] = [
    {
      title: 'Core',
      note: 'The local daemon that owns apps, scans and snapshots. Nothing leaves this machine.',
      rows: [
        ['Status', online ? `online${version ? ` · ${version}` : ''}` : 'not running'],
        ['Endpoint', 'http://localhost:7710'],
        ['Event stream', events === 'live' ? `live · ${eventCount} received` : events],
      ],
    },
    {
      title: 'Services',
      note: 'What the core talks to while it works.',
      rows: [
        ['Perimeter proxy', 'http://localhost:8000'],
        ['Perimeter admin', 'http://localhost:7701'],
        ['Nucleus', 'http://localhost:7700'],
      ],
    },
  ]

  const tiles: [string, string][] = [
    ['Events', String(eventCount)],
    ['Services', String(groups[1].rows.length)],
    ['Version', version ?? '—'],
  ]

  return (
    <>
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <p className="text-[13px] leading-[1.55] text-ash">
          Where Vantage talks to the rest of Sentinel.
        </p>
        <Button variant="secondary" size="sm" onClick={() => void copyDiagnostics()}>
          {copied ? <Check aria-hidden /> : <Copy aria-hidden />}
          {copied ? 'Copied' : 'Copy diagnostics'}
        </Button>
      </div>

      <div className="mb-10 mt-6 grid grid-cols-3 gap-4">
        {tiles.map(([label, value]) => (
          <div key={label} className="border-t border-gold/50 p-6">
            <div className="text-[11px] uppercase tracking-[0.08em] text-ash-dim">{label}</div>
            <div className="mt-1.5 font-mono text-[26px] leading-none tabular-nums text-ivory">
              {value}
            </div>
          </div>
        ))}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        {groups.map((group) => (
          <Card key={group.title}>
            <CardHeader>
              <div>
                <CardTitle>{group.title}</CardTitle>
                <p className="mt-1 text-[12px] leading-snug text-ash">{group.note}</p>
              </div>
              {group.title === 'Core' && (
                <Badge tone={online ? 'verdigris' : 'ash'}>{online ? 'connected' : 'offline'}</Badge>
              )}
            </CardHeader>
            <CardBody>
              <dl className="grid gap-y-2">
                {group.rows.map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-6 pb-2 last:pb-0">
                    <dt className="text-[13px] text-ash">{k}</dt>
                    <dd className="font-mono text-[12px] text-ivory">{v}</dd>
                  </div>
                ))}
              </dl>
            </CardBody>
          </Card>
        ))}

        <div className="lg:col-span-2">
          <AISection core={status} mode={mode} />
        </div>

        {onRestartSetup && (
          <Card className="lg:col-span-2">
            <CardHeader>
              <div>
                <CardTitle>Setup walkthrough</CardTitle>
                <p className="mt-1 text-[12px] leading-snug text-ash">
                  New to Sentinel, or showing it to someone? Guided setup walks through one app: add
                  it, scan it, pick protections.
                </p>
              </div>
              <Badge tone="ash">simple mode</Badge>
            </CardHeader>
            <CardBody>
              <Button variant="secondary" size="sm" onClick={onRestartSetup}>
                Run setup again
              </Button>
            </CardBody>
          </Card>
        )}

        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Diagnostics</CardTitle>
            <span className="text-[11px] text-ash-dim">what Copy diagnostics copies</span>
          </CardHeader>
          <CardBody>
            <pre className="max-h-32 overflow-auto whitespace-pre-wrap border border-seam/60 p-4 font-mono text-[11px] leading-relaxed text-ash">
              {diagnostics}
            </pre>
          </CardBody>
        </Card>
      </div>
    </>
  )
}

/** The AI card: loads the core's settings, or says why it cannot and what to do. */
function AISection({ core, mode }: { core: CoreStatus; mode: Mode }) {
  const settings = useSettings(core)
  const availability = settings.availability
  const ai = useAIStatus(core)

  if (availability.state === 'checking') {
    return (
      <Card>
        <CardHeader>
          <CardTitle>AI</CardTitle>
          <Badge tone="ash">checking</Badge>
        </CardHeader>
        <CardBody>Checking how this build gets its models…</CardBody>
      </Card>
    )
  }

  if (availability.state === 'unavailable') {
    const offline = availability.reason === 'offline'
    const missing = availability.reason === 'missing'
    return (
      <Card>
        <CardHeader>
          <CardTitle>AI</CardTitle>
          <Badge tone="ash">{offline ? 'core offline' : missing ? 'not in this build' : 'not loaded'}</Badge>
        </CardHeader>
        <CardBody>
          <p className="text-ivory">{availability.message}</p>
          <p className="mt-2">
            {missing
              ? 'Until a core with the settings route is running, the core reads SENTINEL_AI_* from its environment. You can still scan apps; Dragnet runs rule-only without a model.'
              : offline
                ? 'AI settings live in the core. Start it with make dev, then try again.'
                : 'Check that the Vantage core is running and try again.'}
          </p>
          <EnvStatus ai={ai} />
          <Button
            variant="secondary"
            size="sm"
            className="mt-3"
            onClick={() => void settings.reload()}
          >
            Try again
          </Button>
        </CardBody>
      </Card>
    )
  }

  return (
    <AIForm
      settings={availability.settings}
      mode={mode}
      saving={settings.saving}
      saved={settings.saved}
      saveError={settings.saveError}
      onSave={settings.save}
      onReload={settings.reload}
    />
  )
}

/** What the core's environment gave it, for the screens that cannot edit settings. */
function EnvStatus({ ai }: { ai: AIAvailability }) {
  if (ai.state === 'checking') {
    return <p className="mt-3 text-[12px] text-ash">Checking the core's AI status…</p>
  }
  if (ai.state === 'unavailable') {
    return (
      <p className="mt-3 text-[12px] text-ash">
        The core has no AI status to report either ({ai.message.replace(/\.$/, '')}).
      </p>
    )
  }
  if (!ai.ai.configured) {
    return (
      <p className="mt-3 text-[12px] text-ash">
        Right now the core has no model configured. Dragnet still runs, rule-only.
      </p>
    )
  }
  return (
    <p className="mt-3 text-[12px] text-ash">
      Right now:{' '}
      <span className="text-ivory">
        {providerLabel(ai.ai.provider)} · {ai.ai.model.trim() || 'no model set'}
      </span>{' '}
      — {ai.ai.local ? 'stays on this machine' : 'cloud, with your approval before sending'}.
    </p>
  )
}

type AIFormState = {
  provider: AIProviderKind
  baseURL: string
  model: string
  visionModel: string
  consentPreview: boolean
  apiKey: string
}

function formFrom(settings: SettingsBody): AIFormState {
  return {
    provider: settings.ai.provider,
    baseURL: settings.ai.baseURL,
    model: settings.ai.model,
    visionModel: settings.ai.visionModel,
    consentPreview: settings.ai.consentPreview,
    apiKey: '',
  }
}

function AIForm({
  settings,
  mode,
  saving,
  saved,
  saveError,
  onSave,
  onReload,
}: {
  settings: SettingsBody
  mode: Mode
  saving: boolean
  saved: boolean
  saveError: string | null
  onSave: (update: AISettingsUpdate) => Promise<boolean>
  onReload: () => Promise<void>
}) {
  const [form, setForm] = useState<AIFormState>(() => formFrom(settings))
  const [advancedOpen, setAdvancedOpen] = useState(mode === 'advanced')
  const [formError, setFormError] = useState<string | null>(null)

  // A save (or a reload) returns the truth from the core; start the form there.
  // Keyed to the stored AI fields only, so re-checking Ollama does not wipe a
  // key the user is halfway through typing.
  const baseline = JSON.stringify(settings.ai)
  useEffect(() => {
    setForm(formFrom(settings))
    setFormError(null)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [baseline])

  const ollama = settings.ollama
  const models = ollama.models

  const dirty =
    form.provider !== settings.ai.provider ||
    form.baseURL.trim() !== settings.ai.baseURL.trim() ||
    form.model.trim() !== settings.ai.model.trim() ||
    form.visionModel.trim() !== settings.ai.visionModel.trim() ||
    form.consentPreview !== settings.ai.consentPreview ||
    form.apiKey.trim() !== ''

  function choose(provider: AIProviderKind) {
    setFormError(null)
    setForm((f) => {
      const same = f.provider === provider
      return {
        ...f,
        provider,
        // The key and the model names belong to the provider they were typed for.
        apiKey: '',
        model: !same
          ? provider === 'ollama'
            ? (models[0] ?? '')
            : ''
          : provider === 'ollama' && !models.includes(f.model)
            ? (models[0] ?? '')
            : f.model,
        visionModel: same ? f.visionModel : '',
      }
    })
  }

  function submit(e: React.FormEvent) {
    e.preventDefault()
    if (!dirty || saving) return
    if (form.provider === 'byo') {
      if (!form.baseURL.trim()) {
        setFormError('Add the base URL first, for example https://api.openai.com/v1.')
        return
      }
      if (!settings.ai.hasKey && !form.apiKey.trim()) {
        setFormError('Paste your API key, or choose another provider.')
        return
      }
    }
    if (form.provider === 'ollama' && !form.model.trim()) {
      setFormError(
        'Pick a model first. If none are listed, pull one in a terminal (for example ollama pull qwen2.5:3b), then check again.',
      )
      return
    }
    setFormError(null)
    const update: AISettingsUpdate = {
      provider: form.provider,
      baseURL: form.provider === 'byo' ? form.baseURL.trim() : '',
      model: form.model.trim(),
      visionModel: form.visionModel.trim(),
      consentPreview: form.consentPreview,
      // An empty key keeps whatever the core stored; the raw key never comes back here.
      ...(form.provider === 'byo' && form.apiKey.trim() ? { apiKey: form.apiKey.trim() } : {}),
    }
    void onSave(update).then((ok) => {
      if (ok) setForm((f) => ({ ...f, apiKey: '' }))
    })
  }

  const modelFields = (
    <div className="grid gap-3 sm:grid-cols-2">
      {form.provider !== 'ollama' && (
        <Field
          id="ai-model"
          label="Text model"
          hint="Triage, fixes and copy. Blank lets the core pick a default."
        >
          <input
            id="ai-model"
            value={form.model}
            onChange={(e) => setForm((f) => ({ ...f, model: e.target.value }))}
            placeholder={form.provider === 'cloud' ? 'Sentinel Cloud default' : 'gpt-4o-mini'}
            className={inputClass}
          />
        </Field>
      )}
      <Field
        id="ai-vision-model"
        label="Vision model"
        hint="Reads screenshots. Blank skips image checks."
      >
        <input
          id="ai-vision-model"
          value={form.visionModel}
          onChange={(e) => setForm((f) => ({ ...f, visionModel: e.target.value }))}
          placeholder={form.provider === 'ollama' ? 'qwen2.5vl:3b' : 'gpt-4o-mini'}
          className={inputClass}
        />
      </Field>
    </div>
  )

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>AI</CardTitle>
          <p className="mt-1 text-[13px] text-ash">
            The model Vantage uses for triage and fixes. Scanning works without one.
          </p>
        </div>
        <Badge tone={form.provider === 'ollama' ? 'verdigris' : 'gold'}>
          {providerOptions.find((p) => p.id === form.provider)?.name ?? 'Provider'}
        </Badge>
      </CardHeader>

      <form onSubmit={submit} className="space-y-5">
        <fieldset>
          <legend className="sr-only">Where the model runs</legend>
          <div className="grid gap-3 md:grid-cols-3">
            {providerOptions.map((opt) => {
              const active = form.provider === opt.id
              return (
                <label
                  key={opt.id}
                  className={cn(
                    'relative cursor-pointer border p-5 transition-colors',
                    'has-[:focus-visible]:outline has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-gold',
                    active ? 'border-gold' : 'border-seam hover:border-ash/60',
                  )}
                >
                  <input
                    type="radio"
                    name="ai-provider"
                    value={opt.id}
                    checked={active}
                    onChange={() => choose(opt.id)}
                    className="sr-only"
                  />
                  <div className="flex items-start justify-between gap-2">
                    <span className="text-[13px] font-medium text-ivory">{opt.name}</span>
                    <span
                      aria-hidden
                      className={cn(
                        'mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full border',
                        active ? 'border-gold' : 'border-ash/50',
                      )}
                    >
                      {active && <span className="size-2 rounded-full bg-gold" />}
                    </span>
                  </div>
                  <p className="mt-1 text-[12px] leading-snug text-ash">{opt.blurb}</p>
                  {opt.id === 'ollama' && (
                    <p
                      className={cn(
                        'mt-2 text-[11px]',
                        ollama.detected ? 'text-verdigris' : 'text-ash',
                      )}
                    >
                      {ollama.detected
                        ? models.length === 0
                          ? 'Running on this machine · no models yet'
                          : `Running on this machine · ${models.length} model${models.length === 1 ? '' : 's'}`
                        : 'Not detected on this machine'}
                    </p>
                  )}
                </label>
              )
            })}
          </div>
        </fieldset>

        {form.provider === 'byo' && (
          <div className="grid gap-3 sm:grid-cols-2">
            <Field
              id="ai-base-url"
              label="Base URL"
              hint="The address your provider gave you, usually ending in /v1."
            >
              <input
                id="ai-base-url"
                value={form.baseURL}
                onChange={(e) => setForm((f) => ({ ...f, baseURL: e.target.value }))}
                placeholder="https://api.openai.com/v1"
                className={inputClass}
              />
            </Field>
            <Field
              id="ai-api-key"
              label="API key"
              hint={
                settings.ai.hasKey
                  ? 'A key is stored. Leaving this blank keeps it; the raw key is never shown again.'
                  : 'Stored by the core on this machine. The raw key is never shown again.'
              }
            >
              <input
                id="ai-api-key"
                type="password"
                autoComplete="off"
                spellCheck={false}
                value={form.apiKey}
                onChange={(e) => setForm((f) => ({ ...f, apiKey: e.target.value }))}
                placeholder={settings.ai.hasKey ? 'Stored — leave blank to keep it' : 'Paste your key'}
                className={inputClass}
              />
            </Field>
          </div>
        )}

        {form.provider === 'byo' && mode === 'simple' && !advancedOpen && (
          <p className="text-[12px] text-ash">
            The core picks a model for this key. Open Advanced to name the text and vision models
            yourself.
          </p>
        )}

        {form.provider === 'ollama' && (
          <div className="border border-seam p-5">
            <p className="text-[13px]">
              {ollama.detected ? (
                <>
                  <span className="text-verdigris">Running on this machine.</span>{' '}
                  {models.length === 0
                    ? 'No models are pulled yet.'
                    : `${models.length} model${models.length === 1 ? '' : 's'} found.`}
                </>
              ) : (
                <span className="text-ivory">Ollama is not detected on this machine.</span>
              )}
            </p>
            {!ollama.detected && (
              <p className="mt-1 text-[12px] text-ash">
                Install Ollama and start it, then check again. Dragnet still runs without it.
              </p>
            )}
            {ollama.detected && models.length === 0 && (
              <p className="mt-1 text-[12px] text-ash">
                In a terminal run{' '}
                <code className="font-mono text-ivory">ollama pull qwen2.5:3b</code>, then check
                again.
              </p>
            )}

            <div className="mt-3 max-w-sm">
              <label htmlFor="ai-ollama-model" className="mb-1.5 block text-[12px] font-medium text-ash">
                Model
              </label>
              <Select
                id="ai-ollama-model"
                value={form.model}
                onChange={(e) => setForm((f) => ({ ...f, model: e.target.value }))}
                disabled={models.length === 0}
                wrapperClassName="w-full"
                className="h-9 px-3 pr-8 text-[13px]"
              >
                {models.length === 0 && <option value="">No models detected</option>}
                {models.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
                {form.model && !models.includes(form.model) && (
                  <option value={form.model}>{form.model} (not detected)</option>
                )}
              </Select>
            </div>

            <p className="mt-3 flex items-center gap-2 text-[12px] text-verdigris">
              <span aria-hidden className="size-1.5 rounded-full bg-verdigris" />
              Nothing leaves this machine.
            </p>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="mt-1 -ml-2"
              onClick={() => void onReload()}
            >
              Check again
            </Button>
          </div>
        )}

        <div className="border border-seam p-5">
          <label className="flex items-start gap-3">
            <input
              type="checkbox"
              checked={form.consentPreview}
              disabled={form.provider === 'ollama'}
              onChange={(e) => setForm((f) => ({ ...f, consentPreview: e.target.checked }))}
              className="mt-0.5 size-4 shrink-0 accent-[#D4A93C] disabled:opacity-50"
            />
            <span>
              <span className={cn('block text-[13px]', form.provider === 'ollama' ? 'text-ash' : 'text-ivory')}>
                Show me the snippets before sending
              </span>
              <span className="mt-0.5 block text-[12px] text-ash">
                {form.provider === 'ollama'
                  ? 'Not needed: with Ollama the text never leaves this machine.'
                  : form.consentPreview
                    ? 'With Sentinel Cloud or your own key, the app shows a redacted preview first. Nothing is sent until you approve it.'
                    : 'Cloud calls will send redacted snippets without asking first. Turn this on to review them before every call.'}
              </span>
            </span>
          </label>
        </div>

        {mode === 'advanced' ? (
          modelFields
        ) : (
          <div>
            <button
              type="button"
              aria-expanded={advancedOpen}
              onClick={() => setAdvancedOpen((v) => !v)}
              className="inline-flex items-center gap-1.5 text-[12px] text-gold hover:text-gold-bright"
            >
              <span aria-hidden>{advancedOpen ? '▾' : '▸'}</span>
              Advanced — choose models per task
            </button>
            {advancedOpen && <div className="mt-3">{modelFields}</div>}
          </div>
        )}

        {formError && (
          <p role="alert" className="text-[13px] text-ember">
            {formError}
          </p>
        )}

        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit" variant="primary" disabled={!dirty || saving}>
            {saving ? 'Saving…' : 'Save'}
          </Button>
          <p
            role="status"
            aria-live="polite"
            className={cn(
              'text-[12px]',
              saveError ? 'text-ember' : saved && !dirty ? 'text-verdigris' : 'text-ash',
            )}
          >
            {saveError
              ? saveError
              : saved && !dirty
                ? 'Saved.'
                : dirty
                  ? 'Unsaved changes.'
                  : 'Everything is saved.'}
          </p>
        </div>

        <p className="text-[12px] text-ash">
          {form.provider === 'ollama'
            ? 'The model runs on this machine. The core only stores the name you picked.'
            : form.provider === 'byo'
              ? 'The core stores the key in its own store on this machine. Vantage never writes it to a file in your project.'
              : 'With Sentinel Cloud, redacted snippets go to Sentinel’s servers only after you approve them.'}
        </p>
      </form>
    </Card>
  )
}

function Field({
  id,
  label,
  hint,
  children,
}: {
  id: string
  label: string
  hint?: string
  children: ReactNode
}) {
  return (
    <div>
      <label htmlFor={id} className="mb-1.5 block text-[12px] font-medium text-ash">
        {label}
      </label>
      {children}
      {hint && <p className="mt-1 text-[11px] leading-snug text-ash">{hint}</p>}
    </div>
  )
}
