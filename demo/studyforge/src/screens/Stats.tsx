import { useMemo } from "react"
import type { Card, Note, ReviewEntry } from "../lib/db"
import { easeBuckets } from "../lib/scheduler"

type Props = {
  notes: Note[]
  cards: Card[]
  reviews: ReviewEntry[]
}

const DAY = 24 * 60 * 60 * 1000

function dayKey(d: Date): string {
  return d.toISOString().slice(0, 10)
}

function startOfDay(d: Date): number {
  const copy = new Date(d)
  copy.setHours(0, 0, 0, 0)
  return copy.getTime()
}

export default function Stats({ notes, cards, reviews }: Props) {
  const stats = useMemo(() => {
    const now = new Date()
    const today = startOfDay(now)
    const dueCount = cards.filter((c) => new Date(c.due).getTime() < today + DAY).length

    // Streak: walk back from today (or yesterday if nothing today yet).
    const days = new Set(reviews.map((r) => dayKey(new Date(r.at))))
    let streak = 0
    let cursor = today
    if (!days.has(dayKey(new Date(today)))) {
      cursor = today - DAY
    }
    while (days.has(dayKey(new Date(cursor)))) {
      streak += 1
      cursor -= DAY
    }

    const recent = reviews.filter((r) => new Date(r.at).getTime() > now.getTime() - 30 * DAY)
    const kept = recent.filter((r) => r.grade !== "again").length
    const retention = recent.length === 0 ? 0 : Math.round((kept / recent.length) * 100)

    const buckets = [
      { label: "Today", count: cards.filter((c) => new Date(c.due).getTime() < today + DAY).length },
      {
        label: "Tomorrow",
        count: cards.filter((c) => {
          const t = new Date(c.due).getTime()
          return t >= today + DAY && t < today + 2 * DAY
        }).length,
      },
      {
        label: "Next 3 days",
        count: cards.filter((c) => {
          const t = new Date(c.due).getTime()
          return t >= today + 2 * DAY && t < today + 4 * DAY
        }).length,
      },
      {
        label: "Next 7 days",
        count: cards.filter((c) => {
          const t = new Date(c.due).getTime()
          return t >= today + 4 * DAY && t < today + 8 * DAY
        }).length,
      },
      { label: "Later", count: cards.filter((c) => new Date(c.due).getTime() >= today + 8 * DAY).length },
    ]

    return {
      dueCount,
      streak,
      retention,
      reviewCount: recent.length,
      buckets,
      maxBucket: Math.max(1, ...buckets.map((b) => b.count)),
      ease: easeBuckets(cards),
      recent: reviews.slice(0, 6),
    }
  }, [cards, reviews])

  return (
    <div className="stats">
      <div className="tiles">
        <div className="tile">
          <span className="tile-label">Due today</span>
          <strong className="tile-value">{stats.dueCount}</strong>
          <span className="muted small">of {cards.length} cards</span>
        </div>
        <div className="tile">
          <span className="tile-label">Streak</span>
          <strong className="tile-value">{stats.streak}🔥</strong>
          <span className="muted small">{stats.streak === 1 ? "day in a row" : "days in a row"}</span>
        </div>
        <div className="tile">
          <span className="tile-label">Retention</span>
          <strong className="tile-value">{stats.retention}%</strong>
          <span className="muted small">last 30 days, {stats.reviewCount} reviews</span>
        </div>
        <div className="tile">
          <span className="tile-label">Library</span>
          <strong className="tile-value">{notes.length}</strong>
          <span className="muted small">notes · {cards.length} cards</span>
        </div>
      </div>

      <div className="grid two">
        <section className="card">
          <h2>Upcoming reviews</h2>
          <ul className="bars">
            {stats.buckets.map((b) => (
              <li key={b.label}>
                <span className="bar-label">{b.label}</span>
                <span className="bar-track">
                  <span className="bar-fill" style={{ width: `${(b.count / stats.maxBucket) * 100}%` }} />
                </span>
                <span className="bar-count">{b.count}</span>
              </li>
            ))}
          </ul>
        </section>

        <section className="card">
          <h2>Card difficulty</h2>
          <p className="hint">Ease factor after the last review. Low ease means the card keeps coming back.</p>
          <ul className="bars">
            {stats.ease.map((b) => (
              <li key={b.label}>
                <span className="bar-label">{b.label}</span>
                <span className="bar-track">
                  <span
                    className="bar-fill alt"
                    style={{ width: `${(b.count / Math.max(1, cards.length)) * 100}%` }}
                  />
                </span>
                <span className="bar-count">{b.count}</span>
              </li>
            ))}
          </ul>
        </section>
      </div>

      <section className="card">
        <h2>Recent reviews</h2>
        {stats.recent.length === 0 ? (
          <p className="empty">No reviews yet. Head to Review.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Card</th>
                <th>Grade</th>
                <th>When</th>
              </tr>
            </thead>
            <tbody>
              {stats.recent.map((r) => {
                const card = cards.find((c) => c.id === r.cardId)
                return (
                  <tr key={r.id}>
                    <td>{card ? card.question : "(deleted card)"}</td>
                    <td>
                      <span className={`grade-tag ${r.grade}`}>{r.grade}</span>
                    </td>
                    <td className="muted small">
                      {new Date(r.at).toLocaleString(undefined, {
                        month: "short",
                        day: "numeric",
                        hour: "numeric",
                        minute: "2-digit",
                      })}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
      </section>
    </div>
  )
}
