package perimeter

import (
	"log"
	"os"
	"time"
)

// CurrentBundle is the bundle every response path reads. Callers get a pointer
// to the loaded value under the gateway's lock, so a reload swaps it atomically
// and no request sees a half-updated bundle.
func (g *Gateway) CurrentBundle() *Bundle {
	g.mu.Lock()
	defer g.mu.Unlock()
	return &g.bundle
}

// SetBundledByPath records where the bundle came from, so a re-approval can be
// noticed without a restart. It is deliberately optional: a bundle built in
// memory (tests, HonestOnly) has no file and never reloads.
func (g *Gateway) SetBundledByPath(path string) {
	if path == "" {
		return
	}
	info, err := os.Stat(path)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.bundlePath = path
	if err == nil {
		g.bundleMod = info.ModTime()
	}
}

// reloadBundle picks up a re-approved bundle. It stats at most every 30 seconds
// — one syscall per half minute, not per request — and a file that no longer
// verifies leaves the previous bundle serving: an invalid signature is not an
// upgrade.
func (g *Gateway) reloadBundle(now time.Time) {
	g.mu.Lock()
	path, last, lastAt := g.bundlePath, g.bundleMod, g.bundleAt
	if path == "" || now.Sub(lastAt) < 30*time.Second {
		g.bundleAt = now
		g.mu.Unlock()
		return
	}
	g.bundleAt = now
	g.mu.Unlock()

	info, err := os.Stat(path)
	if err != nil || !info.ModTime().After(last) {
		return
	}
	b, err := LoadBundle(path)
	if err != nil {
		log.Printf("perimeter: maze bundle %s changed but does not verify: %v", path, err)
		return
	}
	g.mu.Lock()
	g.bundle, g.bundleMod = b, info.ModTime()
	g.mu.Unlock()
	log.Printf("perimeter: maze bundle reloaded from %s (rotation %s)", path, b.Rotation)
}
