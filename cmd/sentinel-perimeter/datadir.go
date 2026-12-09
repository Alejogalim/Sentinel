package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/Alejogalim/sentinel/internal/perimeter"
)

// applyDataDir points the documented env overrides at cfg.DataDir when the
// operator did not set them: a packaged deployment has one writable volume and
// it holds the store, the cookie secret and (through LoadConfig) the watermark
// ledger. Explicit environment variables still win.
func applyDataDir(cfg perimeter.Config) {
	if cfg.DataDir == "" {
		return
	}
	if os.Getenv("SENTINEL_DB") == "" {
		_ = os.Setenv("SENTINEL_DB", filepath.Join(cfg.DataDir, "sentinel.db"))
	}
	if os.Getenv("PERIMETER_SECRET_FILE") == "" {
		_ = os.Setenv("PERIMETER_SECRET_FILE", filepath.Join(cfg.DataDir, "secret"))
	}
}

// adminLoopback reports whether addr keeps the admin API off the network. An
// empty host means every interface, a wildcard address is not loopback, and a
// name other than "localhost" cannot be checked without resolving it, so it is
// refused too: a token without TLS must never leave the machine.
func adminLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
