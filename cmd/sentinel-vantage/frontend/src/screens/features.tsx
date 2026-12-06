import { Badge } from '../components/ui/badge'
import { Card, CardBody, CardHeader, CardTitle } from '../components/ui/card'

type Feature = {
  key: string
  title: string
  question: string
  copy: string
  owner: string
}

const features: Feature[] = [
  {
    key: 'dragnet',
    title: 'Dragnet',
    question: 'How exposed is my app?',
    copy: 'Scans a URL or folder for secrets, logic in the client bundle, source maps, endpoint maps and prompt leaks. Every finding carries a fix.',
    owner: 'T1',
  },
  {
    key: 'perimeter',
    title: 'Perimeter',
    question: 'Protect it',
    copy: 'A gateway in front of your app. It scores each session server-side and escalates when something maps you faster than a person can click.',
    owner: 'L1',
  },
  {
    key: 'tripwire',
    title: 'Tripwire',
    question: 'Catch copies',
    copy: 'Canaries and watermarks that survive being copied, so a clone can be traced back to the session that took it.',
    owner: 'L2',
  },
  {
    key: 'witness',
    title: 'Witness',
    question: 'Prove it is mine',
    copy: 'A timestamped, verifiable snapshot of what your app was and when. Signed by outside timestamp authorities, without uploading your code.',
    owner: 'T2',
  },
  {
    key: 'lineup',
    title: 'Lineup',
    question: 'Help me act',
    copy: 'Puts your app and a suspected clone side by side, with the evidence and a draft notice you review before sending.',
    owner: 'L3',
  },
  {
    key: 'nightscope',
    title: 'Nightscope',
    question: 'Tell me when someone copies',
    copy: 'A scheduled radar for Tripwire marks and lookalikes across the web, with alerts instead of dashboards you have to remember to check.',
    owner: 'L4',
  },
]

export function FeatureScreen({ screenKey }: { screenKey: string }) {
  const f = features.find((x) => x.key === screenKey)
  if (!f) return null
  return (
    <>
      <div className="mb-6">
        <div className="flex items-center gap-2">
          <h2 className="text-[15px] font-medium text-ivory">{f.title}</h2>
          <Badge tone="ash">{f.owner}</Badge>
        </div>
        <p className="mt-1 text-sm text-ash">{f.question}</p>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>Not wired up yet</CardTitle>
          <Badge tone="gold">shell</Badge>
        </CardHeader>
        <CardBody>{f.copy}</CardBody>
      </Card>
      <p className="mt-4 max-w-2xl text-xs text-ash/80">
        This screen is part of the T0 shell. It gets its real panel when the feature lands, driven by
        the same <code className="font-mono text-ivory">/api/*</code> and{' '}
        <code className="font-mono text-ivory">/api/events</code> endpoints as the rest of Vantage.
      </p>
    </>
  )
}
