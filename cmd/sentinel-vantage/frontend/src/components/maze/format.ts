import type { MazeLeak, MazeProblem, MazeStatus } from '../../lib/api'

export function count(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`
}

/** "Published today, 14:03" — the date, never the word "stale". */
export function publishedLine(published: MazeStatus['published']): string {
  if (!published) return 'Nothing published yet'
  const d = new Date(published.signedAt)
  const at = Number.isNaN(d.getTime())
    ? ''
    : d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })
  if (published.ageDays <= 0) return at ? `Published today, ${at}` : 'Published today'
  if (published.ageDays === 1) return at ? `Published yesterday, ${at}` : 'Published yesterday'
  const days = `${published.ageDays} days ago`
  return at ? `Published ${days}, ${at}` : `Published ${days}`
}

/** The trap's kind in words: the raw enum never reaches the page. */
export function trapKind(kind: string): string {
  switch (kind) {
    case 'endpoint':
      return 'a fake API answer'
    case 'page':
      return 'a fake page'
    case 'row':
      return 'a fake row added to a real answer'
    default:
      return 'a fake answer'
  }
}

/** One sentence for one honest file, so a filename is never unexplained. */
export function fileBlurb(name: string): string {
  switch (name) {
    case 'AGENTS.md':
      return 'the rules and terms for coding agents'
    case 'llms.txt':
      return 'a short index for language models'
    case 'robots.txt':
      return 'what crawlers may read'
    default:
      return 'a notice file every agent reads'
  }
}

/** What one linter rule means, in a sentence a person can act on. */
export function ruleSentence(rule: string): string {
  switch (rule) {
    case 'destructive':
      return 'It would delete or break something in your app.'
    case 'non-ascii':
      return 'It uses a character a terminal may show differently.'
    case 'hidden-unicode':
      return 'It hides a character people cannot see.'
    case 'a11y-hidden':
      return 'It hides text from some readers, so a person may not see it.'
    case 'credential':
    case 'credential-path':
      return 'It looks like a real password or key.'
    case 'foreign-url':
      return 'It links to a site that is not yours.'
    case 'route-collision':
      return 'It uses a route your app already answers.'
    case 'no-canary':
      return 'It has no marker, so a copy could not be traced back.'
    case 'empty-body':
      return 'It has nothing in it.'
    case 'empty-route':
      return 'It has no route.'
    case 'unknown-kind':
      return 'Perimeter does not know how to serve this kind.'
    case 'placeholder-contact':
      return 'The permission address is still a placeholder, so no one can reach you.'
    default:
      return 'One of Sentinel’s checks stopped here.'
  }
}

/** Where a finding is, in plain words. The raw field path stays in details. */
export function whereSentence(field: string): string {
  if (!field) return 'In this content.'
  if (field.startsWith('files/')) {
    const name = field.slice('files/'.length)
    return name ? `In ${name}.` : 'In a notice file.'
  }
  if (field.startsWith('decoys')) return 'In one of the traps.'
  if (field.startsWith('rotat')) return 'In the publish date.'
  if (field === 'license' || field.endsWith('.license')) return 'In the licence line.'
  if (field === 'contact' || field.endsWith('.contact')) return 'In the permission address.'
  if (field === 'app' || field.endsWith('.app')) return 'In the app name.'
  return 'In this content.'
}

/** A problem as one plain sentence. The rule name and detail go behind the disclosure. */
export function problemSentence(problem: MazeProblem): string {
  return `${whereSentence(problem.field)} ${ruleSentence(problem.rule)}`
}

export function signatureShort(signature: string): string {
  return signature.length > 34 ? `${signature.slice(0, 20)}…${signature.slice(-10)}` : signature
}

/** What a repo leak means: the trap content is in a file that ships. */
export function leakSentence(leak: MazeLeak): string {
  const what = leak.what.trim()
  if (what.startsWith('trap route ')) {
    return `A trap route is in this file: ${what.slice('trap route '.length)}`
  }
  if (what.startsWith('trap canary ')) {
    return `A trap marker is in this file: ${what.slice('trap canary '.length)}`
  }
  if (what.startsWith('hidden Unicode ')) {
    return `A hidden character is in this file (${what.slice('hidden Unicode '.length)}).`
  }
  return what || 'Trap content is in a file your repo tracks.'
}
