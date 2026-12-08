package dragnet

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

// sentinelIgnoreFile is the scan-only ignore list at the scan root. It uses
// gitignore syntax and changes what Sentinel reads, not what git tracks.
const sentinelIgnoreFile = ".sentinelignore"

type sentinelRule struct {
	negate   bool
	dirOnly  bool
	anchored bool
	pattern  []string
}

// sentinelIgnore is the parsed .sentinelignore of one scan root. The zero value
// ignores nothing.
type sentinelIgnore struct {
	rules []sentinelRule
}

// loadSentinelIgnore parses root/.sentinelignore. A missing file ignores nothing.
func loadSentinelIgnore(root string) sentinelIgnore {
	body, err := os.ReadFile(filepath.Join(root, sentinelIgnoreFile))
	if err != nil {
		return sentinelIgnore{}
	}
	var rules []sentinelRule
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var r sentinelRule
		if strings.HasPrefix(line, "!") {
			r.negate = true
			line = line[1:]
		}
		if strings.HasSuffix(line, "/") {
			r.dirOnly = true
			line = strings.TrimSuffix(line, "/")
		}
		if line == "" {
			continue
		}
		if strings.Contains(line, "/") {
			r.anchored = true
		}
		r.pattern = strings.Split(strings.TrimPrefix(line, "/"), "/")
		rules = append(rules, r)
	}
	return sentinelIgnore{rules: rules}
}

// ignored reports whether the file or folder at rel (slash-separated, relative
// to the scan root) is ignored. Every rule is tried against rel and each folder
// on the way to it, in order, and the last match decides. Ignoring a folder
// therefore ignores everything under it.
func (s sentinelIgnore) ignored(rel string, isDir bool) bool {
	if len(s.rules) == 0 {
		return false
	}
	segs := strings.Split(rel, "/")
	ignored := false
	for i := 1; i <= len(segs); i++ {
		dir := i < len(segs) || isDir
		for _, r := range s.rules {
			if r.matches(segs[:i], dir) {
				ignored = !r.negate
			}
		}
		if ignored && i < len(segs) {
			return true // an ignored folder takes everything under it
		}
	}
	return ignored
}

func (r sentinelRule) matches(segs []string, dir bool) bool {
	if r.dirOnly && !dir {
		return false
	}
	if !r.anchored {
		ok, _ := path.Match(r.pattern[0], segs[len(segs)-1])
		return ok
	}
	return matchSegments(r.pattern, segs)
}

// matchSegments matches a slash-split pattern against path segments, where a
// "**" segment matches zero or more whole segments.
func matchSegments(pat, segs []string) bool {
	if len(pat) == 0 {
		return len(segs) == 0
	}
	if pat[0] == "**" {
		for i := 0; i <= len(segs); i++ {
			if matchSegments(pat[1:], segs[i:]) {
				return true
			}
		}
		return false
	}
	if len(segs) == 0 {
		return false
	}
	ok, _ := path.Match(pat[0], segs[0])
	return ok && matchSegments(pat[1:], segs[1:])
}
