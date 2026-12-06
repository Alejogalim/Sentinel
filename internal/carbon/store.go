package carbon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ResultsDir is where Carbon run logs live. SENTINEL_CARBON_RESULTS overrides the
// default docs/results/carbon under the repository root.
func ResultsDir(repoRoot string) string {
	if dir := strings.TrimSpace(os.Getenv("SENTINEL_CARBON_RESULTS")); dir != "" {
		return dir
	}
	return filepath.Join(repoRoot, "docs", "results", "carbon")
}

// WriteLogs stores each run as one indented JSON file under dir. Names follow the
// contract (<started UTC 20060102T150405Z>-<kind>-<target>-<variant>-<n>.json);
// an existing file is never overwritten — a numeric suffix is added instead.
func WriteLogs(dir string, logs []RunLog) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("carbon: results dir %s: %w", dir, err)
	}
	for _, l := range logs {
		if l.V == 0 {
			l.V = 2
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false) // keep <out> and URLs readable in the UI
		enc.SetIndent("", "  ")
		if err := enc.Encode(l); err != nil {
			return fmt.Errorf("carbon: encode log %s/%s: %w", l.Target, l.Variant, err)
		}
		data := buf.Bytes()

		base := fmt.Sprintf("%s-%s-%s-%s-%d",
			startedStamp(l.Started), safeName(l.Kind), safeName(l.Target), safeName(l.Variant), l.N)
		if err := writeOnce(dir, base, data); err != nil {
			return err
		}
	}
	return nil
}

func startedStamp(t time.Time) string {
	return t.UTC().Format("20060102T150405Z")
}

// safeName keeps file names portable: anything outside [A-Za-z0-9._-] becomes '_'.
func safeName(s string) string {
	if s == "" {
		return "unknown"
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

// writeOnce creates base.json exclusively, or base-2.json, base-3.json, ... when
// that name is taken, so a rerun never destroys an earlier measurement.
func writeOnce(dir, base string, data []byte) error {
	for i := 1; ; i++ {
		name := base + ".json"
		if i > 1 {
			name = fmt.Sprintf("%s-%d.json", base, i)
		}
		path := filepath.Join(dir, name)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("carbon: create %s: %w", path, err)
		}
		_, werr := f.Write(data)
		cerr := f.Close()
		if werr != nil {
			return fmt.Errorf("carbon: write %s: %w", path, werr)
		}
		if cerr != nil {
			return fmt.Errorf("carbon: close %s: %w", path, cerr)
		}
		return nil
	}
}
