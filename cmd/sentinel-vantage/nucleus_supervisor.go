package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// The desktop app owns a local Nucleus when one is not already running. The
// backend server still owns the scheduler; the app only starts and watches it,
// so a normal user never has to open a terminal or run `make dev`.
//
// A remote SENTINEL_NUCLEUS_URL is never started or stopped: it is somebody
// else's server and the app is only a client.

type nucleusSupervisor struct {
	mu    sync.Mutex
	url   string
	cmd   *exec.Cmd
	log   string
	watch bool
}

// localNucleus is set by the GUI entry point. The headless `core` command leaves
// it nil, because a CLI should not surprise the operator with a child process.
var localNucleus *nucleusSupervisor

func newNucleusSupervisor() *nucleusSupervisor {
	// Bindings generation and CI run the app once with no intention of leaving
	// a scheduler behind. An explicit 0 is the escape hatch; the normal app
	// leaves it unset.
	if strings.TrimSpace(os.Getenv("SENTINEL_NUCLEUS_AUTOSTART")) == "0" {
		return nil
	}
	raw := strings.TrimSpace(os.Getenv("SENTINEL_NUCLEUS_URL"))
	if raw == "" {
		raw = defaultNucleusURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		u, _ = url.Parse(defaultNucleusURL)
	}
	if u == nil || !isLoopbackHost(u.Hostname()) {
		return nil
	}
	return &nucleusSupervisor{
		url: strings.TrimRight(u.String(), "/"),
		log: filepath.Join(nightscopeDataDir(), "nucleus.log"),
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ensureNucleus is what the core's "Run now" route calls. A nil supervisor
// means a remote or headless install: nothing to start, so the proxy is allowed
// to try the configured URL as-is.
func ensureNucleus(ctx context.Context) error {
	if localNucleus == nil {
		return nil
	}
	return localNucleus.Ensure(ctx)
}

// Ensure starts Nucleus when it is not answering. It holds one lock so a
// scheduled monitor and a "Run now" request cannot spawn two processes.
func (s *nucleusSupervisor) Ensure(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.healthy(ctx) {
		return nil
	}
	// A child that is still alive but not ready may just be starting up.
	if s.cmd != nil && s.cmd.Process != nil {
		if err := s.waitHealthy(ctx, 2*time.Second); err == nil {
			return nil
		}
		s.stopLocked()
	}

	bin, err := findNucleusBinary()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.log), 0o700); err != nil {
		return fmt.Errorf("nucleus log dir: %w", err)
	}
	logFile, err := os.OpenFile(s.log, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open %s: %w", s.log, err)
	}
	defer logFile.Close()

	listen := listenAddr(s.url)
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), "NUCLEUS_LISTEN="+listen)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", bin, err)
	}
	s.cmd = cmd

	if err := s.waitHealthy(ctx, 8*time.Second); err != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		s.cmd = nil
		return fmt.Errorf("%w (log: %s)", err, s.log)
	}
	return nil
}

// Watch restarts Nucleus if it exits while the app is open. The status panel
// already says "paused" when the service is down; this is what makes the next
// scheduled sweep recover without asking the user to restart the whole app.
func (s *nucleusSupervisor) Watch(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !s.healthy(ctx) {
				if err := s.Ensure(ctx); err != nil {
					log.Printf("vantage: nucleus: %v", err)
				}
			}
		}
	}
}

// Stop asks the child to shut down, then kills it if it does not. Only a child
// this app started is stopped; a Nucleus from `make dev` is left alone.
func (s *nucleusSupervisor) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
}

func (s *nucleusSupervisor) stopLocked() {
	if s.cmd == nil || s.cmd.Process == nil {
		return
	}
	_ = s.cmd.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() {
		_, _ = s.cmd.Process.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = s.cmd.Process.Kill()
		<-done
	}
	s.cmd = nil
}

func (s *nucleusSupervisor) healthy(ctx context.Context) bool {
	return s.waitHealthy(ctx, 0) == nil
}

func (s *nucleusSupervisor) waitHealthy(ctx context.Context, d time.Duration) error {
	deadline := time.Now().Add(d)
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url+"/healthz", nil)
		if err != nil {
			return err
		}
		res, err := (&http.Client{Timeout: 500 * time.Millisecond}).Do(req)
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return nil
			}
		}
		if time.Now().After(deadline) {
			if err != nil {
				return err
			}
			return fmt.Errorf("nucleus is not answering on %s", s.url)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(120 * time.Millisecond):
		}
	}
}

// listenAddr turns the URL into the address Nucleus should bind. The default is
// already loopback; a URL with another port keeps that port.
func listenAddr(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "127.0.0.1:7700"
	}
	host := u.Hostname()
	if host == "" || host == "localhost" {
		host = "127.0.0.1"
	}
	port := u.Port()
	if port == "" {
		port = "7700"
	}
	return net.JoinHostPort(host, port)
}

// findNucleusBinary looks where the packaged app and a dev build put the
// sibling binary, then on PATH. A missing binary is a first-class error: the
// screen says the radar service could not start and names the log.
func findNucleusBinary() (string, error) {
	name := "sentinel-nucleus"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if p := strings.TrimSpace(os.Getenv("SENTINEL_NUCLEUS_BIN")); p != "" {
		if isExecutable(p) {
			return p, nil
		}
		return "", fmt.Errorf("SENTINEL_NUCLEUS_BIN=%s is not executable", p)
	}

	exe, err := os.Executable()
	if err == nil {
		exe, _ = filepath.EvalSymlinks(exe)
		dir := filepath.Dir(exe)
		candidates := []string{
			filepath.Join(dir, name),                      // same folder (Linux/Windows, bundled macOS)
			filepath.Join(dir, "..", "Resources", name),   // macOS .app Resources
			filepath.Join(dir, "..", "..", "..", name),    // macOS: bin/ beside the .app
			filepath.Join(filepath.Dir(os.Args[0]), name), // absolute invocation
		}
		for _, c := range candidates {
			if isExecutable(c) {
				return filepath.Clean(c), nil
			}
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("could not find %s; package it beside Sentinel Vantage or set SENTINEL_NUCLEUS_BIN", name)
}

func isExecutable(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return info.Mode()&0o111 != 0
}
