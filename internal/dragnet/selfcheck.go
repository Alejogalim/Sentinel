package dragnet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// SelfCheckResult is what a fix did when it was tried on a scratch copy of the
// tree: whether the finding it targets is gone, and how many findings the scan
// saw before and after.
type SelfCheckResult struct {
	Closed bool `json:"closed"`
	Before int  `json:"findingsBefore"`
	After  int  `json:"findingsAfter"`
}

// A self-check copies the tree, so it is bounded: a monorepo is not copied to
// answer one preview.
const (
	selfCheckMaxFiles = 5000
	selfCheckMaxBytes = 50 << 20
)

// selfCheckSkip are the directories a self-check does not copy. They are either
// history or generated output, and none of them changes what the scan sees.
var selfCheckSkip = map[string]bool{
	".git": true, "node_modules": true, "dist": true, "build": true, ".next": true, "coverage": true,
}

// SelfCheck answers "would this fix close this finding?" without touching the
// real tree. It copies root into a temp dir, scans the copy, applies fx to the
// copy, scans it again, and reports whether target is gone. The copy is always
// removed. Symlinks are not followed or copied, so nothing outside root is read
// through the copy.
//
// Closed is true only when target was in the first scan and is absent from the
// second: a finding the scan never saw cannot be "closed" by a fix.
func SelfCheck(ctx context.Context, root string, fx Fix, target Finding) (SelfCheckResult, error) {
	var res SelfCheckResult
	dir, cleanup, err := scratchCopy(ctx, root)
	if err != nil {
		return res, err
	}
	defer cleanup()

	first, err := ScanFolder(ctx, dir)
	if err != nil {
		return res, fmt.Errorf("selfcheck: scan copy: %w", err)
	}
	if err := Apply(dir, fx); err != nil {
		return res, fmt.Errorf("selfcheck: apply to copy: %w", err)
	}
	second, err := ScanFolder(ctx, dir)
	if err != nil {
		return res, fmt.Errorf("selfcheck: rescan copy: %w", err)
	}

	want := Fingerprint(target)
	res.Before = len(first.Findings)
	res.After = len(second.Findings)
	res.Closed = hasFingerprint(first.Findings, want) && !hasFingerprint(second.Findings, want)
	return res, nil
}

// CopyTree copies the tree under src into a fresh temp dir, with the same skips
// and size limits a self-check uses. The caller runs cleanup when it is done
// with dst; on error nothing is left behind.
func CopyTree(src string) (dst string, cleanup func(), err error) {
	return scratchCopy(context.Background(), src)
}

// scratchCopy is CopyTree with the caller's context, so a cancelled request
// stops the copy instead of finishing it.
func scratchCopy(ctx context.Context, src string) (string, func(), error) {
	abs, err := filepath.Abs(src)
	if err != nil {
		return "", nil, fmt.Errorf("copy: resolve root: %w", err)
	}
	if abs, err = filepath.EvalSymlinks(abs); err != nil {
		return "", nil, fmt.Errorf("copy: resolve root: %w", err)
	}
	dir, err := os.MkdirTemp("", "sentinel-selfcheck-*")
	if err != nil {
		return "", nil, fmt.Errorf("copy: temp dir: %w", err)
	}
	cleanup := func() { os.RemoveAll(dir) }
	if err := selfCheckCopy(ctx, abs, dir); err != nil {
		cleanup()
		return "", nil, err
	}
	return dir, cleanup, nil
}

func hasFingerprint(fs []Finding, fp string) bool {
	for _, f := range fs {
		if Fingerprint(f) == fp {
			return true
		}
	}
	return false
}

// selfCheckCopy copies the regular files under src into dst, skipping selfCheckSkip
// directories. It stops with a "too large" error past the file or byte cap.
func selfCheckCopy(ctx context.Context, src, dst string) error {
	var files int
	var bytes int64
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		out := filepath.Join(dst, rel)
		if d.IsDir() {
			if rel != "." && selfCheckSkip[d.Name()] {
				return filepath.SkipDir
			}
			return os.MkdirAll(out, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil // symlinks, sockets and pipes stay out of the copy
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		files++
		bytes += info.Size()
		if files > selfCheckMaxFiles || bytes > selfCheckMaxBytes {
			return errSelfCheckTooLarge
		}
		return selfCheckFile(p, out, info.Mode().Perm())
	})
	if err != nil && !errors.Is(err, errSelfCheckTooLarge) {
		return fmt.Errorf("selfcheck: copy tree: %w", err)
	}
	return err
}

var errSelfCheckTooLarge = errors.New("too large for a self-check")

func selfCheckFile(from, to string, perm fs.FileMode) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
