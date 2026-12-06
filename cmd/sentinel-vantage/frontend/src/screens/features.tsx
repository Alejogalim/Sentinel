import { Badge } from '../components/ui/badge'
import { Card, CardBody, CardHeader, CardTitle } from '../components/ui/card'

type Feature = {
  key: string
  title: string
  question: string
  copy: string
}

const features: Feature[] = [
  {
    key: 'dragnet',
    title: 'Dragnet',
    question: 'How exposed is my app?',
    copy: 'Scans a URL or folder for secrets, logic in the client bundle, source maps, endpoint maps and prompt leaks. Every finding carries a fix.',
  },
  {
    key: 'perimeter',
    title: 'Perimeter',
    question: 'Protect it',
    copy: 'A gateway in front of your app. It scores each session server-side and escalates when something maps you faster than a person can click.',
  },
  {
    key: 'tripwire',
    title: 'Tripwire',
    question: 'Catch copies',
    copy: 'Canaries and watermarks that survive being copied, so a clone can be traced back to the session that took it.',
  },
  {
    key: 'witness',
    title: 'Witness',
    question: 'Prove it is mine',
    copy: 'A timestamped, verifiable snapshot of what your app was and when. Signed by outside timestamp authorities, without uploading your code.',
  },
  {
    key: 'lineup',
    title: 'Lineup',
    question: 'Help me act',
    copy: 'Puts your app and a suspected clone side by side, with the evidence and a draft notice you review before sending.',
  },
  {
    key: 'nightscope',
    title: 'Nightscope',
    question: 'Tell me when someone copies',
    copy: 'A scheduled radar for Tripwire marks and lookalikes across the web, with alerts instead of dashboards you have to remember to check.',
  },
]

export function FeatureScreen({ screenKey }: { screenKey: string }) {
  const f = features.find((x) => x.key === screenKey)
  if (!f) return null
  return (
    <>
      <div className="mb-6">
        <h2 className="text-[15px] font-medium text-ivory">{f.title}</h2>
        <p className="mt-1 text-sm text-ash">{f.question}</p>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>Not built yet</CardTitle>
          <Badge tone="gold">planned</Badge>
        </CardHeader>
        <CardBody>{f.copy}</CardBody>
      </Card>
      <p className="mt-4 max-w-2xl text-xs leading-snug text-ash">
        Nothing on this screen changes your app yet, and nothing is broken: {f.title} gets its real
        panel when the feature lands. Dragnet, Maze and Witness already work today — start there.
      </p>
    </>
  )
}
