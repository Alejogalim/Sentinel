import { useEffect, useMemo, useState } from "react"
import type { Card, Note } from "../lib/db"
import {
  describeInterval,
  dueToday,
  formatDue,
  intervalLabel,
  previewInterval,
  type Grade,
} from "../lib/scheduler"

type Props = {
  cards: Card[]
  notes: Note[]
  onGrade: (card: Card, grade: Grade) => Card
  onOpenNotes: () => void
}

const GRADES: { grade: Grade; label: string; key: string }[] = [
  { grade: "again", label: "Again", key: "1" },
  { grade: "hard", label: "Hard", key: "2" },
  { grade: "good", label: "Good", key: "3" },
  { grade: "easy", label: "Easy", key: "4" },
]

export default function Review({ cards, notes, onGrade, onOpenNotes }: Props) {
  const [session, setSession] = useState<string[]>(() => dueToday(cards).map((c) => c.id))
  const [pos, setPos] = useState(0)
  const [revealed, setRevealed] = useState(false)
  const [toast, setToast] = useState("")

  const current = cards.find((c) => c.id === session[pos])
  const total = session.length
  const done = pos >= total || !current

  const upcoming = useMemo(
    () =>
      cards
        .filter((c) => !session.includes(c.id))
        .sort((a, b) => new Date(a.due).getTime() - new Date(b.due).getTime())
        .slice(0, 5),
    [cards, session],
  )

  const nextDue = useMemo(() => {
    const sorted = [...cards].sort((a, b) => new Date(a.due).getTime() - new Date(b.due).getTime())
    return sorted[0]
  }, [cards])

  useEffect(() => {
    if (done) return
    function onKey(e: KeyboardEvent) {
      if (e.key === " " && !revealed) {
        e.preventDefault()
        setRevealed(true)
        return
      }
      if (!revealed) return
      const hit = GRADES.find((g) => g.key === e.key)
      if (hit) {
        e.preventDefault()
        grade(hit.grade)
      }
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  })

  function grade(g: Grade) {
    if (!current) return
    const updated = onGrade(current, g)
    setToast(`Marked “${g}” — next review ${formatDue(updated.due)} (${describeInterval(updated)})`)
    setRevealed(false)
    setPos((p) => p + 1)
  }

  function studyAhead() {
    const ahead = [...cards]
      .sort((a, b) => new Date(a.due).getTime() - new Date(b.due).getTime())
      .slice(0, 5)
      .map((c) => c.id)
    setSession(ahead)
    setPos(0)
    setRevealed(false)
    setToast("Studying ahead — these cards are not due yet.")
  }

  function reloadQueue() {
    setSession(dueToday(cards).map((c) => c.id))
    setPos(0)
    setRevealed(false)
    setToast("")
  }

  if (done) {
    return (
      <div className="grid review">
        <section className="card center">
          <div className="done-mark">✓</div>
          <h2>{total === 0 ? "Nothing due right now" : "Session finished"}</h2>
          <p className="hint">
            {total === 0
              ? "Your next card comes back later. Adding notes is the fastest way to grow the deck."
              : `You reviewed ${total} card${total === 1 ? "" : "s"} today.`}
          </p>
          {nextDue && (
            <p className="muted">
              Next card due {formatDue(nextDue.due)} · {cards.length} cards in total
            </p>
          )}
          <div className="row center-row">
            <button className="btn primary" onClick={studyAhead}>
              Study ahead
            </button>
            <button className="btn ghost" onClick={reloadQueue}>
              Reload queue
            </button>
            <button className="btn ghost" onClick={onOpenNotes}>
              Back to notes
            </button>
          </div>
          {toast && <p className="status">{toast}</p>}
        </section>
      </div>
    )
  }

  const note = notes.find((n) => n.id === current.noteId)

  return (
    <div className="grid review">
      <section className="card">
        {toast && <div className="status">{toast}</div>}

        <div className="row between">
          <span className="muted small">
            Card {pos + 1} of {total} {note ? `· ${note.title}` : ""}
          </span>
          <span className="muted small">{intervalLabel(current)}</span>
        </div>

        <div className="progress">
          <div className="progress-fill" style={{ width: `${(pos / total) * 100}%` }} />
        </div>

        <div className="flashcard">
          <p className="question">{current.question}</p>

          {revealed ? (
            <div className="answer">
              <span className="answer-label">Answer</span>
              <p>{current.answer}</p>
              <p className="muted small">
                Due {formatDue(current.due)} · interval {describeInterval(current)} · ease{" "}
                {current.ease.toFixed(2)}
              </p>
            </div>
          ) : (
            <button className="btn show" onClick={() => setRevealed(true)}>
              Show answer <kbd>space</kbd>
            </button>
          )}
        </div>

        {revealed ? (
          <div className="grades">
            {GRADES.map(({ grade: g, label, key }) => (
              <button key={g} className={`grade ${g}`} onClick={() => grade(g)}>
                <strong>{label}</strong>
                <small>{previewInterval(current, g)}</small>
                <kbd>{key}</kbd>
              </button>
            ))}
          </div>
        ) : (
          <p className="hint">Reveal the answer before grading. Be honest — the scheduler depends on it.</p>
        )}
      </section>

      <aside className="card side">
        <h3>Up next</h3>
        {upcoming.length === 0 ? (
          <p className="empty">Nothing else queued.</p>
        ) : (
          <ul className="queue">
            {upcoming.map((c) => (
              <li key={c.id}>
                <span className="queue-q">{c.question}</span>
                <span className="muted small">{formatDue(c.due)}</span>
              </li>
            ))}
          </ul>
        )}

        <h3>Card state</h3>
        <dl className="kv">
          <div>
            <dt>Ease</dt>
            <dd>{current.ease.toFixed(2)}</dd>
          </div>
          <div>
            <dt>Interval</dt>
            <dd>{describeInterval(current)}</dd>
          </div>
          <div>
            <dt>Reps</dt>
            <dd>{current.reps}</dd>
          </div>
          <div>
            <dt>Lapses</dt>
            <dd>{current.lapses}</dd>
          </div>
        </dl>
        <p className="muted small">
          Scheduling runs locally with SM-2: interval × ease, lapses reset the card to 10 minutes.
        </p>
      </aside>
    </div>
  )
}
