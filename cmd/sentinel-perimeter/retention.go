package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/perimeter"
	"github.com/Alejogalim/sentinel/internal/store"
)

// secretFile is where the cookie-signing secret lives when the environment does
// not set one. It must be stable across restarts: a fresh random secret every
// start invalidates every cookie, which re-keys every visitor as a stranger and
// discards exactly the recognition this file exists to provide.
func secretFile() string {
	if p := strings.TrimSpace(os.Getenv("PERIMETER_SECRET_FILE")); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".local", "share", "sentinel", "perimeter.key")
}

// loadSecret returns PERIMETER_SECRET when set, else the contents of the key
// file, creating it on first run. The source is returned for the startup log so
// an operator can tell a pinned secret from a generated one.
func loadSecret() ([]byte, string, error) {
	if v := os.Getenv("PERIMETER_SECRET"); v != "" {
		return []byte(v), "PERIMETER_SECRET", nil
	}
	path := secretFile()
	if path == "" {
		return nil, "", fmt.Errorf("no home directory for the key file; set PERIMETER_SECRET or PERIMETER_SECRET_FILE")
	}
	if b, err := os.ReadFile(path); err == nil {
		secret := strings.TrimSpace(string(b))
		if secret == "" {
			return nil, "", fmt.Errorf("%s is empty; delete it and restart to generate one", path)
		}
		return []byte(secret), path, nil
	} else if !os.IsNotExist(err) {
		return nil, "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", err
	}
	secret := hex.EncodeToString(raw)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, "", err
	}
	// 0600: the secret signs session cookies, so another user reading it could
	// mint a valid session for any id.
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		return nil, "", err
	}
	return []byte(secret), path, nil
}

// loadReputation seeds the gateway's memory from the durable sessions, with the
// configured forgiveness. A store that cannot be read leaves memory empty rather
// than failing the gateway: protection must work even when history does not.
func loadReputation(gw *perimeter.Gateway, st *store.Store, cfg perimeter.Config, now time.Time) {
	if st == nil || cfg.Reputation.MaxAgeHours <= 0 {
		gw.SetReputation(perimeter.NewReputation(0, 0))
		return
	}
	age := time.Duration(cfg.Reputation.MaxAgeHours) * time.Hour
	decay := time.Duration(cfg.Reputation.DecayHours) * time.Hour
	rep := perimeter.NewReputation(age, decay)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := st.RecentAttribution(ctx, now.Add(-age), 5000)
	if err != nil {
		log.Printf("perimeter: reputation: %v (starting with an empty memory)", err)
		gw.SetReputation(rep)
		return
	}
	entries := make([]perimeter.ReputationEntry, 0, len(rows))
	backfilled := 0
	for _, r := range rows {
		hash := r.IPHash
		if hash == "" && r.IP != "" {
			// A row written before the column existed still has its address, so the
			// hash can be derived once and stored: recognition then works for it and
			// retention can remove the address later without losing the client.
			hash = gw.HashIP(r.IP)
			if err := st.SetIPHash(ctx, r.ID, hash); err != nil {
				log.Printf("perimeter: reputation: backfill %s: %v", r.ID, err)
			} else {
				backfilled++
			}
		}
		entries = append(entries, perimeter.ReputationEntry{
			Session: r.ID, IPHash: hash, UA: r.UA, Level: r.Level,
			Risk: r.Risk, Records: r.Records, Signals: r.Signals, LastSeen: r.LastSeen,
		})
	}
	if backfilled > 0 {
		log.Printf("perimeter: reputation: backfilled %d session hash(es)", backfilled)
	}
	rep.Load(entries, now)
	gw.SetReputation(rep)
	log.Printf("perimeter: reputation: %d remembered client(s), %s of memory, one level forgiven per %s",
		rep.Len(), age, decay)
}

// LoadState returns the gateway state the store kept, converted to the records
// perimeter.RestoreState installs. It is the "load on start" half of the durable
// copy: the gateway installs its sink once at startup, and SetSink calls this so
// a restart resumes with the levels, record counts and pins it left at.
func (s storeSink) LoadState(since time.Time) ([]perimeter.StateRecord, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	state, err := s.st.LoadPerimeterState(ctx, since)
	if err != nil {
		return nil, err
	}
	out := make([]perimeter.StateRecord, 0, len(state.Sessions)+len(state.Clients)+len(state.Addresses))
	for _, r := range state.Sessions {
		out = append(out, perimeter.StateRecord{
			Kind: perimeter.StateSession, ID: r.Session, Client: r.Client, IPHash: r.IPHash, UA: r.UA,
			Level: r.Level, Hard: r.Hard, Records: r.Records,
			PinUntil: r.PinUntil, AllowedUntil: r.AllowedUntil,
			FirstSeen: r.FirstSeen, LastSeen: r.LastSeen,
		})
	}
	for _, r := range state.Clients {
		out = append(out, perimeter.StateRecord{
			Kind: perimeter.StateClient, ID: r.Client, Client: r.Client, IPHash: r.IPHash, UA: r.UA,
			Level: r.Level, Hard: r.Hard, Records: r.Records, Stopped: r.Stopped,
			MarksServed: r.Marks, Attacks: r.Attacks, Sessions: r.Sessions, Signals: r.Signals,
			AllowedUntil: r.AllowedUntil, FirstSeen: r.FirstSeen, LastSeen: r.LastSeen,
		})
	}
	for _, r := range state.Addresses {
		out = append(out, perimeter.StateRecord{
			Kind: perimeter.StateAddress, ID: r.IPHash, IPHash: r.IPHash, Records: r.Records,
			RecordsSince: r.RecordsSince, PinUntil: r.PinUntil, AllowedUntil: r.AllowedUntil,
			LastSeen: r.LastSeen,
		})
	}
	return out, nil
}

// sweepRetention removes raw addresses older than the retention window, once at
// startup and then every six hours. Nothing else is deleted: the session rows
// keep their level and their keyed hash, so recognition is unaffected.
func sweepRetention(st *store.Store, cfg perimeter.Config) {
	if st == nil || cfg.Retention.Days <= 0 {
		return
	}
	cutoff := time.Now().Add(-time.Duration(cfg.Retention.Days) * 24 * time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	n, err := st.RetentionSweep(ctx, cutoff)
	if err != nil {
		log.Printf("perimeter: retention: %v", err)
		return
	}
	if n > 0 {
		log.Printf("perimeter: retention: removed raw addresses from %d session(s) older than %d days", n, cfg.Retention.Days)
	}
}
