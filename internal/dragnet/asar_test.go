package dragnet

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// packAsar lays an index and file bytes out the way Electron's asar writer does:
// a 4-byte pickle, the header pickle size, the header pickle, then the bytes.
func packAsar(index, data []byte) []byte {
	pad := (4 - len(index)%4) % 4
	payload := 4 + len(index) + pad
	hdr := 4 + payload
	out := make([]byte, 0, 8+hdr+len(data))
	out = binary.LittleEndian.AppendUint32(out, 4)
	out = binary.LittleEndian.AppendUint32(out, uint32(hdr))
	out = binary.LittleEndian.AppendUint32(out, uint32(payload))
	out = binary.LittleEndian.AppendUint32(out, uint32(len(index)))
	out = append(out, index...)
	out = append(out, make([]byte, pad)...)
	return append(out, data...)
}

// asarPut adds one file under the nested index, appending its bytes to data.
func asarPut(files map[string]any, parts []string, body string, data *[]byte) {
	if len(parts) == 1 {
		files[parts[0]] = map[string]any{"size": len(body), "offset": strconv.Itoa(len(*data))}
		*data = append(*data, body...)
		return
	}
	dir, ok := files[parts[0]].(map[string]any)
	if !ok {
		dir = map[string]any{"files": map[string]any{}}
		files[parts[0]] = dir
	}
	asarPut(dir["files"].(map[string]any), parts[1:], body, data)
}

// buildAsar packs files (slash paths to text) into a valid archive.
func buildAsar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	root := map[string]any{}
	var data []byte
	for _, n := range names {
		asarPut(root, strings.Split(n, "/"), files[n], &data)
	}
	index, err := json.Marshal(map[string]any{"files": root})
	if err != nil {
		t.Fatal(err)
	}
	return packAsar(index, data)
}

// writeArchive stores bytes at root/rel and returns the absolute path.
func writeArchive(t *testing.T, root, rel string, body []byte) string {
	t.Helper()
	abs := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, body, 0o644); err != nil {
		t.Fatal(err)
	}
	return abs
}

const electronMainUnsafe = "const w = new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } })"

func TestAsarTextFindsElectronRuleInsideArchive(t *testing.T) {
	root := t.TempDir()
	body := buildAsar(t, map[string]string{"dist/main.js": electronMainUnsafe, "dist/logo.png": "bytes"})
	abs := writeArchive(t, root, "release/linux-unpacked/resources/app.asar", body)

	res, err := scanAsar(abs, "release/linux-unpacked/resources/app.asar")
	if err != nil {
		t.Fatal(err)
	}
	if res.files != 1 {
		t.Fatalf("read %d text files, want 1 (png is not text)", res.files)
	}
	want := map[string]bool{"electron.node-integration": false, "electron.context-isolation": false}
	for _, f := range res.findings {
		if f.Location.File != "release/linux-unpacked/resources/app.asar!/dist/main.js" {
			t.Errorf("finding named %q, want the archive-relative inner path", f.Location.File)
		}
		if f.Autofix {
			t.Errorf("asar finding %q is autofixable", f.Rule)
		}
		if _, ok := want[f.Rule]; ok {
			want[f.Rule] = true
		}
	}
	for rule, hit := range want {
		if !hit {
			t.Errorf("rule %s did not fire inside the archive", rule)
		}
	}
}

func TestAsarScanFolderReadsPackagedAppAndSkipsLooseBuildOutput(t *testing.T) {
	root := t.TempDir()
	body := buildAsar(t, map[string]string{"dist/main.js": electronMainUnsafe})
	writeArchive(t, root, "dist/app.asar", body)
	// Loose build output under dist/ was never read; it must stay unread.
	writeArchive(t, root, "dist/loose/main.js", []byte(electronMainUnsafe))

	rep, err := ScanFolder(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	inside, loose := 0, 0
	for _, f := range rep.Findings {
		switch {
		case strings.HasPrefix(f.Location.File, "dist/app.asar!/"):
			inside++
		case strings.HasPrefix(f.Location.File, "dist/loose/"):
			loose++
		}
	}
	if inside == 0 {
		t.Error("packaged app.asar inside dist/ produced no findings")
	}
	if loose != 0 {
		t.Errorf("loose file under dist/ was read: %d findings", loose)
	}
}

func TestAsarRejectsCorruptArchives(t *testing.T) {
	good := buildAsar(t, map[string]string{"a.js": "x"})
	badMagic := append([]byte(nil), good...)
	badMagic[0] = 5
	outside := packAsar([]byte(`{"files":{"a.js":{"size":10,"offset":"999"}}}`), nil)
	cases := map[string][]byte{
		"short":     {1, 2, 3},
		"bad magic": badMagic,
		"bad json":  packAsar([]byte("{nope"), nil),
		"outside":   outside,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			abs := writeArchive(t, t.TempDir(), "app.asar", body)
			if _, err := scanAsar(abs, "app.asar"); err == nil {
				t.Fatal("corrupt archive was accepted")
			}
		})
	}
}

func TestAsarUnpackedEntryIsNotReadAndOversizeInnerIsSkipped(t *testing.T) {
	index := []byte(`{"files":{"native.js":{"size":4,"offset":"0","unpacked":true},"b.js":{"size":4,"offset":"0"}}}`)
	abs := writeArchive(t, t.TempDir(), "app.asar", packAsar(index, []byte("abcd")))
	res, err := scanAsar(abs, "app.asar")
	if err != nil {
		t.Fatal(err)
	}
	if res.skipped != 1 || res.files != 1 {
		t.Fatalf("skipped %d files %d, want skipped 1 files 1", res.skipped, res.files)
	}

	big := strings.Repeat("a", asarMaxInner+1)
	index = []byte(fmt.Sprintf(`{"files":{"big.js":{"size":%d,"offset":"0"}}}`, len(big)))
	abs = writeArchive(t, t.TempDir(), "big.asar", packAsar(index, []byte(big)))
	res, err = scanAsar(abs, "big.asar")
	if err != nil {
		t.Fatal(err)
	}
	if res.files != 0 {
		t.Fatalf("oversize inner file was read: files %d", res.files)
	}
}

func TestAsarEntryCountIsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"files":{`)
	for i := 0; i <= asarMaxEntries; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"f%d.js":{"size":0,"offset":"0"}`, i)
	}
	b.WriteString(`}}`)
	abs := writeArchive(t, t.TempDir(), "many.asar", packAsar([]byte(b.String()), nil))
	if _, err := scanAsar(abs, "many.asar"); err == nil {
		t.Fatal("archive over the entry limit was accepted")
	}
}

func TestAsarOverlappingEntriesStopAtArchiveBudget(t *testing.T) {
	// Every entry names the same 64 KiB of bytes. Without a cap on the total read,
	// the reads grow with the entry count. With a budget of four entries, four are
	// read and the other 66 are skipped.
	const (
		n      = 70
		size   = 64 << 10
		budget = 4 * size
	)
	var b strings.Builder
	b.WriteString(`{"files":{`)
	for i := range n {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"f%03d.js":{"size":%d,"offset":"0"}`, i, size)
	}
	b.WriteString(`}}`)
	abs := writeArchive(t, t.TempDir(), "overlap.asar", packAsar([]byte(b.String()), make([]byte, size)))
	res, err := scanAsarBudget(abs, "overlap.asar", budget)
	if err != nil {
		t.Fatal(err)
	}
	if res.bytes > budget {
		t.Fatalf("read %d bytes from one archive, budget is %d", res.bytes, budget)
	}
	if res.files != budget/size || res.files+res.skipped != n {
		t.Fatalf("files %d skipped %d, want %d read and the rest skipped", res.files, res.skipped, budget/size)
	}
}

func TestAsarSymlinkIsNotRead(t *testing.T) {
	root := t.TempDir()
	target := writeArchive(t, root, "real.asar", buildAsar(t, map[string]string{"a.js": electronMainUnsafe}))
	link := filepath.Join(root, "link.asar")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := scanAsar(link, "link.asar"); err == nil {
		t.Fatal("symlinked archive was read")
	}
}
