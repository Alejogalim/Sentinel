package perimeter

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// bundlePollInterval is how often the discovered bundle is checked for a newer
// file. A republish in Vantage writes a new bundle and public key; Perimeter
// picks it up on its own, so the gateway does not have to be restarted to serve
// what the operator just approved.
const bundlePollInterval = 5 * time.Second

// servedBundle returns a snapshot of the content this gateway serves. The copy
// is safe to read after the lock is released because a swap replaces the whole
// value and never mutates the old one.
func (g *Gateway) servedBundle() Bundle {
	g.bundleMu.RLock()
	defer g.bundleMu.RUnlock()
	return g.bundle
}

// SetBundle replaces the content served from now on. It verifies nothing: the
// caller owns verification, and every path that loads from disk goes through
// LoadBundle first.
func (g *Gateway) SetBundle(b Bundle) {
	g.bundleMu.Lock()
	g.bundle = b
	g.bundleMu.Unlock()
}

// WatchBundle polls the bundle a gateway serves and swaps it when a newer file
// verifies. dir is the Maze directory (DefaultMazeDir in production); pinned is
// an explicitly configured maze_bundle path, which wins over discovery. app is
// the name a discovered bundle must match; an explicit path is trusted as given.
//
// A file that does not parse, does not verify, or names another app never
// replaces what is being served: an attacker who can drop a file in the
// directory must not be able to change the decoys in front of a flagged session.
// A failure is logged once per file version, not every poll.
func (g *Gateway) WatchBundle(ctx context.Context, dir, pinned, app string, every time.Duration) {
	if every <= 0 {
		every = bundlePollInterval
	}
	pinned = strings.TrimSpace(pinned)
	app = strings.TrimSpace(app)
	if app == "" {
		app = strings.TrimSpace(g.servedBundle().App)
	}
	if pinned == "" && app == "" {
		log.Printf("perimeter: maze reload off: no app name to match a discovered bundle")
		return
	}
	log.Printf("perimeter: watching for a republished maze bundle (%s)", bundleWatchName(dir, pinned))

	var (
		lastScan string
		badAt    string
	)
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		candidates, scan := bundleCandidates(dir, pinned)
		if scan == lastScan {
			continue
		}
		lastScan = scan
		for _, path := range candidates {
			b, err := LoadBundle(path)
			if err != nil {
				// The newest file is the one a republish would replace. If it
				// does not verify, keep serving what this process already has
				// rather than falling back to an older bundle.
				if at := bundleVersion(path); at != badAt {
					badAt = at
					log.Printf("perimeter: maze bundle %s did not verify (%v); keeping the bundle already loaded", path, err)
				}
				break
			}
			if pinned == "" && !strings.EqualFold(strings.TrimSpace(b.App), app) {
				continue
			}
			current := g.servedBundle()
			if b.Signature == current.Signature {
				continue
			}
			g.SetBundle(b)
			badAt = ""
			log.Printf("perimeter: maze bundle reloaded from %s (app %q, %d decoys)", path, b.App, len(b.Decoys))
			break
		}
	}
}

// bundleCandidates lists the files worth checking, newest first. The returned
// scan string changes whenever any candidate's path, size or modification time
// does, so a poll with nothing new costs one directory read.
func bundleCandidates(dir, pinned string) ([]string, string) {
	if pinned != "" {
		info, err := os.Stat(pinned)
		if err != nil || info.IsDir() {
			return nil, pinned + "|missing"
		}
		return []string{pinned}, bundleStamp(pinned, info.Size(), info.ModTime())
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.bundle.json"))
	if err != nil || len(paths) == 0 {
		return nil, dir + "|empty"
	}
	type candidate struct {
		path string
		mod  time.Time
		size int64
	}
	found := make([]candidate, 0, len(paths))
	var scan strings.Builder
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			continue
		}
		found = append(found, candidate{path: p, mod: info.ModTime(), size: info.Size()})
	}
	sort.SliceStable(found, func(i, j int) bool {
		if !found[i].mod.Equal(found[j].mod) {
			return found[i].mod.After(found[j].mod)
		}
		return found[i].path < found[j].path
	})
	out := make([]string, 0, len(found))
	for _, c := range found {
		out = append(out, c.path)
		fmt.Fprintf(&scan, "%s\n", bundleStamp(c.path, c.size, c.mod))
	}
	return out, scan.String()
}

// bundleStamp identifies a bundle and the public key beside it. The key is part
// of the stamp because Vantage writes the two files one after the other: a poll
// that lands between them must try again when the key appears.
func bundleStamp(path string, size int64, mod time.Time) string {
	pub, err := os.Stat(strings.TrimSuffix(path, ".json") + ".pub.pem")
	pubStamp := "nokey"
	if err == nil && !pub.IsDir() {
		pubStamp = fmt.Sprintf("%d|%d", pub.Size(), pub.ModTime().UnixNano())
	}
	return fmt.Sprintf("%s|%d|%d|%s", path, size, mod.UnixNano(), pubStamp)
}

// bundleVersion identifies one version of one file for log suppression.
func bundleVersion(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return path
	}
	return fmt.Sprintf("%s|%d|%d", path, info.Size(), info.ModTime().UnixNano())
}

// bundleWatchName names where a gateway is looking, for the startup log.
func bundleWatchName(dir, pinned string) string {
	if pinned != "" {
		return pinned
	}
	return dir
}
