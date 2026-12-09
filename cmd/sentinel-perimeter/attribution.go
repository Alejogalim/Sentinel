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
	return s.st.SaveAttributionEvent(ctx, r.TS, r.Session, r.Client, r.Kind, r.Path, r.Reason, r.Risk, r.Level)
}

// SaveState keeps one piece of the gateway's own state: a session's ladder and
// record count, a client row, or an address's day count and pin. It is the
// half that makes a restart resume where the process left off instead of
// forgiving a copier.
func (s storeSink) SaveState(r perimeter.StateRecord) error {
	ctx, cancel := context.WithTimeout(context.Background(), attributionTimeout)
	defer cancel()
	switch r.Kind {
	case perimeter.StateSession:
		return s.st.SavePerimeterSession(ctx, store.PerimeterSessionState{
			Session: r.ID, Client: r.Client, IPHash: r.IPHash, UA: r.UA,
			Level: r.Level, Hard: r.Hard, Records: r.Records,
			PinUntil: r.PinUntil, AllowedUntil: r.AllowedUntil,
			FirstSeen: r.FirstSeen, LastSeen: r.LastSeen,
		})
	case perimeter.StateClient:
		return s.st.SavePerimeterClient(ctx, store.PerimeterClientState{
			Client: r.ID, IPHash: r.IPHash, UA: r.UA,
			Level: r.Level, Hard: r.Hard, Records: r.Records,
			Marks: r.MarksServed, Attacks: r.Attacks, Sessions: r.Sessions,
			Stopped: r.Stopped, Signals: r.Signals, AllowedUntil: r.AllowedUntil,
			FirstSeen: r.FirstSeen, LastSeen: r.LastSeen,
		})
	case perimeter.StateAddress:
		return s.st.SavePerimeterAddress(ctx, store.PerimeterAddressState{
			IPHash: r.IPHash, Records: r.Records, RecordsSince: r.RecordsSince,
			PinUntil: r.PinUntil, AllowedUntil: r.AllowedUntil, LastSeen: r.LastSeen,
		})
	default:
		return nil
	}
}

// ForgetState erases what the durable copy kept for a forget target.
func (s storeSink) ForgetState(t perimeter.ForgetTarget) error {
	ctx, cancel := context.WithTimeout(context.Background(), attributionTimeout)
	defer cancel()
	var hashes []string
	if t.IPHash != "" {
		hashes = append(hashes, t.IPHash)
	}
	if _, err := s.st.ForgetPerimeterState(ctx, t.Sessions, []string{t.Client}, hashes); err != nil {
		return err
	}
	_, err := s.st.ForgetAttribution(ctx, t.Sessions, t.IPHash, t.UA)
	return err
}
