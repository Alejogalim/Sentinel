package main

import (
	"context"
	"time"

	"github.com/Alejogalim/sentinel/internal/perimeter"
	"github.com/Alejogalim/sentinel/internal/store"
)

// storeSink is the gateway's durable attribution: the copy of a session and its
// evidence events that outlives the process. It lives in the command, not in
// `internal/perimeter`, so the detector never depends on a database to score a
// request — it is testable with a nil sink, and a machine without a store still
// runs the gateway.
type storeSink struct{ st *store.Store }

// attributionTimeout bounds one write. A wedge in SQLite must slow attribution,
// never a page view: the caller treats an error as a lost record, not a failure.
const attributionTimeout = 2 * time.Second

func (s storeSink) SaveSession(r perimeter.SessionRecord) error {
	ctx, cancel := context.WithTimeout(context.Background(), attributionTimeout)
	defer cancel()
	return s.st.SaveAttribution(ctx, store.Attribution{
		ID:        r.ID,
		FirstSeen: r.FirstSeen,
		LastSeen:  r.LastSeen,
		Requests:  r.Requests,
		Risk:      r.Risk,
		Level:     r.Level,
		UA:        r.UA,
		IP:        r.IP,
		IPHash:    r.IPHash,
		Records:   r.Records,
		Reason:    r.Reason,
		Signals:   r.Signals,
	})
}

func (s storeSink) SaveEvent(r perimeter.EventRecord) error {
	ctx, cancel := context.WithTimeout(context.Background(), attributionTimeout)
	defer cancel()
	return s.st.SaveAttributionEvent(ctx, r.TS, r.Session, r.Kind, r.Path, r.Reason, r.Risk, r.Level)
}
