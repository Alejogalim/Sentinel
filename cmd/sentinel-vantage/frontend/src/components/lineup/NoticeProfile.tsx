import { useEffect, useState } from 'react'
import { api, type LineupProfile } from '../../lib/api'
import { readProblem } from './format'
import { Badge } from '../ui/badge'
import { Button } from '../ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '../ui/card'

const FIELDS: { key: keyof LineupProfile; label: string; hint?: string; multiline?: boolean }[] = [
  { key: 'name', label: 'Your name', hint: 'The person the host can reach.' },
  { key: 'email', label: 'Email', hint: 'Where the host replies. A takedown needs one.' },
  { key: 'address', label: 'Postal address', hint: 'Some hosts require it in a DMCA notice.', multiline: true },
  { key: 'phone', label: 'Phone', hint: 'Optional unless a host asks for it.' },
  { key: 'company', label: 'Company or studio', hint: 'Shown next to your name when you have one.' },
  { key: 'signature', label: 'Sign-off', hint: 'The line under the draft, e.g. your name and product.' },
]

const inputClass =
  'w-full border border-seam bg-transparent px-3 py-2 text-[13px] text-ivory placeholder:text-ash focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold'

/** The details every draft notice needs, kept on this machine. */
export function NoticeProfileSection({ core }: { core: 'online' | 'connecting' | 'offline' }) {
  const [profile, setProfile] = useState<LineupProfile | null>(null)
  const [loading, setLoading] = useState(false)
  const [problem, setProblem] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [note, setNote] = useState<string | null>(null)

  useEffect(() => {
    if (core !== 'online') return
    let alive = true
    setLoading(true)
    api
      .lineupProfile()
      .then((next) => {
        if (!alive) return
        setProfile(next)
        setProblem(null)
      })
      .catch((e) => {
        if (alive) setProblem(readProblem(e).message)
      })
      .finally(() => {
        if (alive) setLoading(false)
      })
    return () => {
      alive = false
    }
  }, [core])

  function set(key: keyof LineupProfile, value: string) {
    setProfile((prev) => (prev ? { ...prev, [key]: value } : prev))
    setNote(null)
  }

  async function save() {
    if (!profile || saving) return
    setSaving(true)
    setProblem(null)
    try {
      const saved = await api.saveLineupProfile(profile)
      setProfile(saved)
      setNote('Saved. New drafts use these details.')
    } catch (e) {
      setProblem(readProblem(e).message)
    } finally {
      setSaving(false)
    }
  }

  const filled = profile
    ? [profile.name, profile.email, profile.address].filter((v) => v.trim()).length
    : 0

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Notice details</CardTitle>
          <p className="mt-1 max-w-[62ch] text-[12px] leading-snug text-ash">
            Lineup puts these in the draft notice. They stay on this machine; nothing is sent until
            you send it.
          </p>
        </div>
        {profile && <Badge tone={filled === 3 ? 'verdigris' : 'ash'}>{filled} of 3 required</Badge>}
      </CardHeader>
      <CardBody>
        {core !== 'online' ? (
          <p className="text-[12px] text-ash">Start the Vantage core to edit these.</p>
        ) : loading && !profile ? (
          <p className="text-[12px] text-ash">Reading your notice details…</p>
        ) : !profile ? (
          <p role="alert" className="text-[12px] text-ember">
            {problem ?? 'The core did not return a notice profile.'}
          </p>
        ) : (
          <div className="grid gap-4 sm:grid-cols-2">
            {FIELDS.map((field) => (
              <div key={field.key} className={field.multiline ? 'sm:col-span-2' : undefined}>
                <label
                  htmlFor={`notice-profile-${field.key}`}
                  className="text-[11px] uppercase tracking-widest text-ash"
                >
                  {field.label}
                </label>
                {field.multiline ? (
                  <textarea
                    id={`notice-profile-${field.key}`}
                    value={profile[field.key]}
                    onChange={(e) => set(field.key, e.target.value)}
                    rows={2}
                    className={`mt-1 ${inputClass}`}
                  />
                ) : (
                  <input
                    id={`notice-profile-${field.key}`}
                    value={profile[field.key]}
                    onChange={(e) => set(field.key, e.target.value)}
                    className={`mt-1 h-9 ${inputClass}`}
                  />
                )}
                {field.hint && <p className="mt-1 text-[11px] leading-snug text-ash">{field.hint}</p>}
              </div>
            ))}
          </div>
        )}

        {problem && profile && (
          <p role="alert" className="mt-3 text-[12px] text-ember">
            {problem}
          </p>
        )}
        {note && (
          <p role="status" className="mt-3 text-[12px] text-verdigris">
            {note}
          </p>
        )}

        {profile && (
          <div className="mt-4 flex items-center gap-3 border-t border-seam/60 pt-4">
            <Button variant="primary" size="sm" loading={saving} disabled={saving} onClick={() => void save()}>
              Save notice details
            </Button>
            <span className="text-[11px] text-ash">Name, email and postal address are required by most hosts.</span>
          </div>
        )}
      </CardBody>
    </Card>
  )
}
