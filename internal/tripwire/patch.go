package tripwire

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/format"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/store"
)

// Patch is the source injection as a reviewer sees it: the unified diff of
// every file it touches, and the list of those files.
type Patch struct {
	Diff  string   `json:"diff"`
	Files []string `json:"files"`
}

// ErrNoSource is the answer for an app that has no folder to patch: a URL app's
// canaries only travel on the wire, through Perimeter and Maze.
var ErrNoSource = errors.New("tripwire: this app has no local source to patch")

// ErrPlanted reports that the canaries are already in the source: a second
// apply would either duplicate the import or fail on the existing file.
var ErrPlanted = errors.New("tripwire: the canaries are already planted in this app")

// ErrStale reports that the folder no longer produces the patch the reviewer
// previewed: applying a different diff would write something nobody read.
var ErrStale = errors.New("tripwire: the patch changed since this preview; preview it again and review the new diff")

// DiffHash fingerprints a previewed diff, so Apply can refuse a patch the
// reviewer never saw. It is SHA-256 hex over the diff text.
func DiffHash(diff string) string {
	sum := sha256.Sum256([]byte(diff))
	return hex.EncodeToString(sum[:])
}

// Preview builds the patch without writing anything. It is the diff the Vantage
// screen shows before anyone presses Apply.
func Preview(app store.App, cans []Canary) (Patch, error) {
	fx, err := buildFix(app, cans)
	if err != nil {
		return Patch{}, err
	}
	return Patch{Diff: fx.Diff, Files: fx.Files}, nil
}

// Apply writes the patch to the app's folder. Nothing is written unless every
// file in it still matches the text the diff was built from.
func Apply(app store.App, cans []Canary) (Patch, error) {
	fx, err := buildFix(app, cans)
	if err != nil {
		return Patch{}, err
	}
	if err := dragnet.Apply(app.Root, fx); err != nil {
		return Patch{}, err
	}
	return Patch{Diff: fx.Diff, Files: fx.Files}, nil
}

// ApplyOnBranch writes the patch, commits it on a branch of its own and leaves
// the user where they were, so an unsure reviewer can read the commit first.
func ApplyOnBranch(app store.App, cans []Canary) (patch Patch, branch, from string, err error) {
	fx, err := buildFix(app, cans)
	if err != nil {
		return Patch{}, "", "", err
	}
	branch, from, err = dragnet.ApplyOnBranch(app.Root, fx)
	if err != nil {
		return Patch{}, "", "", err
	}
	return Patch{Diff: fx.Diff, Files: fx.Files}, branch, from, nil
}

// buildFix turns the canary set into one dragnet fix. The diff is rendered by
// dragnet's own writer, so Apply and ApplyOnBranch read back exactly the bytes
// the reviewer saw.
func buildFix(app store.App, cans []Canary) (dragnet.Fix, error) {
	if len(cans) == 0 {
		return dragnet.Fix{}, errNoCanaries
	}
	v := inspectApp(app)
	if v.lang == "" || v.root == "" {
		return dragnet.Fix{}, ErrNoSource
	}
	var (
		edits []dragnet.Edit
		err   error
	)
	switch v.lang {
	case "ts":
		edits, err = planTS(v, cans)
	case "go":
		edits, err = planGo(v, cans)
	default:
		return dragnet.Fix{}, ErrNoSource
	}
	if err != nil {
		return dragnet.Fix{}, err
	}
	diff, files := dragnet.BuildPatch(edits)
	if diff == "" {
		return dragnet.Fix{}, ErrPlanted
	}
	return dragnet.Fix{
		FindingID: "tripwire",
		Title:     "Plant Tripwire canaries in " + app.Name,
		Kind:      "tripwire",
		Path:      files[0],
		Diff:      diff,
		Files:     files,
	}, nil
}

// readText reads a root-relative file and reports whether it exists.
func readText(root, rel string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return "", false
	}
	return string(b), true
}

// byKind groups canary values by kind, in generation order.
func byKind(cans []Canary) map[string][]string {
	out := map[string][]string{}
	for _, c := range cans {
		out[c.Kind] = append(out[c.Kind], c.Value)
	}
	return out
}

// planTS adds one decoy module and one import in the app entry. The module's
// exported names are the canaries, and the entry references the first one, so a
// bundler keeps the module instead of tree-shaking the marks away.
func planTS(v vocab, cans []Canary) ([]dragnet.Edit, error) {
	if v.entryFile == "" {
		return nil, fmt.Errorf("tripwire: cannot find the app entry under %s", v.root)
	}
	entry, ok := readText(v.root, v.entryFile)
	if !ok {
		return nil, fmt.Errorf("tripwire: cannot read %s", v.entryFile)
	}
	kinds := byKind(cans)
	fns := kinds["function"]
	if len(fns) == 0 {
		return nil, fmt.Errorf("tripwire: the canary set has no function mark for a TypeScript module")
	}
	spec, err := importSpec(v.entryFile, v.helper)
	if err != nil {
		return nil, err
	}

	// A module that already carries every current mark has nothing to do. One
	// that exists but carries retired marks is replaced: regenerating canaries
	// must not leave the source planted with a set nothing looks for any more,
	// which used to strand the feature with "already planted" and no way back.
	module, exists := readText(v.root, v.helper)
	if exists && carriesAll(module, cans) {
		return nil, ErrPlanted
	}

	edits := []dragnet.Edit{}
	if exists {
		edits = append(edits, dragnet.Edit{Path: v.helper, Before: module, After: tsModule(v, kinds)})
	} else {
		edits = append(edits, dragnet.Edit{Path: v.helper, After: tsModule(v, kinds), Create: true})
	}
	if !strings.Contains(entry, spec) {
		edits = append(edits, dragnet.Edit{Path: v.entryFile, Before: entry, After: insertImport(entry, spec)})
	}
	return edits, nil
}

// carriesAll reports whether every canary value already appears in text.
func carriesAll(text string, cans []Canary) bool {
	for _, c := range cans {
		if c.Value != "" && !strings.Contains(text, c.Value) {
			return false
		}
	}
	return len(cans) > 0
}

// importSpec is the specifier an entry at entryRel uses for the module at
// moduleRel, both root-relative: "./lib/studyforge-telemetry".
func importSpec(entryRel, moduleRel string) (string, error) {
	target := strings.TrimSuffix(moduleRel, path.Ext(moduleRel))
	rel, err := filepath.Rel(path.Dir(entryRel), target)
	if err != nil {
		return "", fmt.Errorf("tripwire: relate %s to %s: %w", moduleRel, entryRel, err)
	}
	return "./" + filepath.ToSlash(rel), nil
}

// camel makes a JS identifier out of a kebab-case name.
func camel(s string) string {
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == '-' || r == '_' || r == '.' })
	if len(parts) == 0 {
		return "app"
	}
	var b strings.Builder
	b.WriteString(parts[0])
	for _, p := range parts[1:] {
		b.WriteString(title(p))
	}
	out := b.String()
	if out == "" || (out[0] >= '0' && out[0] <= '9') {
		return "app" + out
	}
	return out
}

// tsModule renders the decoy module. Every canary appears twice: as its own
// exported name (what a source copy carries) and as a string in one exported
// table (what survives a minified bundle, where identifiers are renamed). The
// table escapes to a module-level global, so a dead-code pass cannot prove it
// unused and drop the marks the entry imported this module to keep.
func tsModule(v vocab, kinds map[string][]string) string {
	var (
		b      strings.Builder
		inputs []string
		names  []string
	)
	// The file lands in someone's tree: it has to read like the app wrote it.
	// No "Sentinel", no "decoy", no "canary" — a comment naming this project is
	// exactly what makes a cleanup pass delete the module and its import.
	b.WriteString("// Telemetry labels shared by " + v.name + " screens and reports.\n")
	b.WriteString("// Imported for its side effect at boot so the labels stay in the bundle.\n\n")

	for _, f := range kinds["field"] {
		b.WriteString("export const " + f + " = 'unset'\n")
		inputs = append(inputs, f)
		names = append(names, f)
	}
	var table []string
	table = append(table, kinds["sku"]...)
	table = append(table, kinds["endpoint"]...)
	for _, fn := range kinds["function"] {
		names = append(names, fn)
	}
	table = append(table, names...)
	name := camel(v.slug) + "TelemetryLabels"
	inputs = append(inputs, name)
	if len(table) > 0 {
		b.WriteString("\nexport const " + name + " = [")
		for i, val := range table {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(strconv.Quote(val))
		}
		b.WriteString("]\n")
	}
	first := kinds["function"][0]
	b.WriteString("\nexport function " + first + "(seed?: string): string {\n")
	b.WriteString("\treturn [" + strings.Join(inputs, ", ") + ", seed ?? ''].join(':')\n")
	b.WriteString("}\n")
	b.WriteString("\nconst registry = globalThis as typeof globalThis & { __" + camel(v.slug) + "Telemetry?: unknown }\n")
	b.WriteString("registry.__" + camel(v.slug) + "Telemetry = [" + first + ", " + strings.Join(inputs, ", ") + "]\n")
	return b.String()
}

// planGo adds a decoy handler file (a route handler plus the row it serves) and
// one registration line in the app's own route table.
func planGo(v vocab, cans []Canary) ([]dragnet.Edit, error) {
	mux, ok := readText(v.root, v.muxFile)
	if !ok {
		return nil, fmt.Errorf("tripwire: cannot read the route table %s", v.muxFile)
	}
	kinds := byKind(cans)
	fns := kinds["function"]
	if len(fns) == 0 {
		return nil, fmt.Errorf("tripwire: the canary set has no function mark for a Go handler")
	}
	route := routeOf(kinds, v)
	module, exists := readText(v.root, v.helper)
	registered := strings.Contains(mux, fns[0]) || strings.Contains(mux, route)
	if exists && registered && carriesAll(module, cans) {
		return nil, ErrPlanted
	}

	edits := []dragnet.Edit{}
	if exists {
		edits = append(edits, dragnet.Edit{Path: v.helper, Before: module, After: goModule(v, kinds)})
	} else {
		edits = append(edits, dragnet.Edit{Path: v.helper, After: goModule(v, kinds), Create: true})
	}
	// A rotation reuses the same handler name only by chance; when the route is
	// already registered with the old handler, leave the mux alone and let the
	// replaced module carry the new marks.
	if !registered {
		name, err := muxVarName(mux)
		if err != nil {
			return nil, err
		}
		register := "\t" + name + ".HandleFunc(\"" + route + "\", " + fns[0] + ")\n"
		patched, err := insertAfterMuxAssign(mux, name, register)
		if err != nil {
			return nil, err
		}
		edits = append(edits, dragnet.Edit{Path: v.muxFile, Before: mux, After: patched})
	}
	return edits, nil
}

// routeOf picks the decoy route: the generated endpoint canary when there is
// one, else a last-resort path below the app's own API prefix.
func routeOf(kinds map[string][]string, v vocab) string {
	if eps := kinds["endpoint"]; len(eps) > 0 {
		return eps[0]
	}
	return v.apiBase + "/_v7/" + v.slug + "-internal"
}

// goModule renders the decoy handler file: one row struct whose fields are the
// field canaries, one handler named after a function canary, and one marks list
// holding the values that are not otherwise identifiers. The row's values and
// the marks list are canaries, so a copy of the API carries them even after a
// field name is renamed.
func goModule(v vocab, kinds map[string][]string) string {
	fields := kinds["field"]
	if len(fields) == 0 {
		fields = []string{strings.ToLower(v.slug) + "Alias"}
	}
	var marks []string
	marks = append(marks, kinds["sku"]...)
	marks = append(marks, kinds["endpoint"]...)
	marks = append(marks, kinds["function"][1:]...)
	if len(marks) == 0 {
		// The row still needs something to look like a data row.
		marks = append(marks, v.slug+"-internal")
	}
	sku := v.slug + "-0000-X"
	if len(kinds["sku"]) > 0 {
		sku = kinds["sku"][0]
	}

	var b strings.Builder
	b.WriteString("package " + v.pkgName() + "\n\n")
	b.WriteString("// Telemetry helpers used by " + v.name + " diagnostics.\n")
	b.WriteString("// Registered in the app's own route table like any other handler.\n\n")
	b.WriteString("import (\n\t\"encoding/json\"\n\t\"net/http\"\n)\n\n")
	b.WriteString("type telemetryRow struct {\n")
	tags := []string{"alias", "tenant", "origin", "channel"}
	for i, f := range fields {
		tag := tags[i%len(tags)]
		b.WriteString("\t" + f + " string `json:\"" + tag + "\"`\n")
	}
	b.WriteString("\tSKU string `json:\"sku\"`\n")
	b.WriteString("\tMarks []string `json:\"marks\"`\n")
	b.WriteString("\tStatus string `json:\"status\"`\n")
	b.WriteString("}\n\n")
	b.WriteString("func " + kinds["function"][0] + "(w http.ResponseWriter, r *http.Request) {\n")
	b.WriteString("\trow := telemetryRow{")
	for _, f := range fields {
		b.WriteString(f + ": \"internal\", ")
	}
	b.WriteString("SKU: " + strconv.Quote(sku) + ", Status: \"draft\"}")
	b.WriteString("\n\trow.Marks = append(row.Marks, ")
	if len(marks) > 0 {
		for i, m := range marks {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(strconv.Quote(m))
		}
	} else {
		b.WriteString("\"ledger\"")
	}
	b.WriteString(")\n")
	b.WriteString("\tbody, err := json.Marshal(row)\n")
	b.WriteString("\tif err != nil {\n\t\thttp.Error(w, \"unavailable\", http.StatusInternalServerError)\n\t\treturn\n\t}\n")
	b.WriteString("\tw.Header().Set(\"Content-Type\", \"application/json\")\n")
	b.WriteString("\t_, _ = w.Write(body)\n")
	b.WriteString("}\n")
	// The generated file lands in the user's tree, so it has to look like Go
	// they wrote: field names line up, tabs and all. A failure to format means
	// the template is broken; emitting it unformatted would hide that.
	src, err := format.Source([]byte(b.String()))
	if err != nil {
		return b.String()
	}
	return string(src)
}

// pkgName is the package of the file the mux lives in, taken from that file's
// own package clause.
func (v *vocab) pkgName() string {
	body, _ := readText(v.root, v.muxFile)
	for _, line := range strings.Split(body, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "package "); ok {
			if name := strings.TrimSpace(rest); name != "" {
				return name
			}
		}
	}
	return "main"
}

// muxVarName is the variable a file assigns http.NewServeMux() to. It used to be
// assumed to be "mux", which turned any app written "m := http.NewServeMux()"
// into code that does not compile.
func muxVarName(body string) (string, error) {
	for _, raw := range strings.Split(body, "\n") {
		l := strings.TrimSpace(raw)
		i := strings.Index(l, "http.NewServeMux()")
		if i < 0 {
			continue
		}
		lhs := strings.TrimSpace(l[:i])
		lhs = strings.TrimPrefix(lhs, "var ")
		lhs = strings.TrimSuffix(lhs, "=")
		lhs = strings.TrimSpace(lhs)
		// "mux := " leaves "mux :=", "var mux = " leaves "mux"; both end in the name
		// after trimming the operator.
		lhs = strings.TrimSuffix(lhs, ":")
		lhs = strings.TrimSpace(lhs)
		if lhs == "" || strings.ContainsAny(lhs, " \t.,;()[]") {
			continue
		}
		return lhs, nil
	}
	return "", fmt.Errorf("tripwire: cannot find the variable that builds the mux")
}

// insertAfterMuxAssign adds line directly after the assignment that builds the
// mux. Registering there is always valid — handlers may be registered in any
// order — and it works for the shape real programs use, where the mux is passed
// to ListenAndServe rather than returned. The older "before the return" rule
// failed on exactly that shape.
func insertAfterMuxAssign(body, name, line string) (string, error) {
	lines := strings.Split(body, "\n")
	for i, l := range lines {
		if !strings.Contains(l, "http.NewServeMux()") {
			continue
		}
		indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
		reg := indent + strings.TrimSpace(line)
		out := make([]string, 0, len(lines)+1)
		out = append(out, lines[:i+1]...)
		out = append(out, reg)
		out = append(out, lines[i+1:]...)
		return strings.Join(out, "\n"), nil
	}
	return "", fmt.Errorf("tripwire: cannot find where the mux is built to register the decoy route")
}

// insertBeforeMuxReturn is kept for the one case insertAfterMuxAssign cannot
// serve: a file whose mux assignment is not on its own line. It adds the line
// before the return that mentions the mux.
func insertBeforeMuxReturn(body, name, line string) (string, error) {
	lines := strings.Split(body, "\n")
	start := -1
	for i, l := range lines {
		if !strings.Contains(l, "http.NewServeMux()") {
			continue
		}
		for j := i; j >= 0; j-- {
			if strings.HasPrefix(lines[j], "func ") {
				start = j
				break
			}
		}
		break
	}
	if start < 0 {
		return "", fmt.Errorf("tripwire: cannot find the function that builds the mux to register the decoy route")
	}
	for i := start + 1; i < len(lines); i++ {
		if strings.HasPrefix(lines[i], "func ") {
			break
		}
		trimmed := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(trimmed, "return ") || !strings.Contains(trimmed, name) {
			continue
		}
		out := make([]string, 0, len(lines)+1)
		out = append(out, lines[:i]...)
		out = append(out, strings.TrimSuffix(line, "\n"))
		out = append(out, lines[i:]...)
		return strings.Join(out, "\n"), nil
	}
	return "", fmt.Errorf("tripwire: cannot find the mux-building function's return to register the decoy route")
}

// insertImport puts the side-effect import after the entry's directive prologue.
// A bundler reads "use client" from the first statement in the file; an import
// placed above it turns a client component into a server one, which is a broken
// patch that no test caught because nothing ran tsc.
func insertImport(entry, spec string) string {
	block := "import '" + spec + "'\n"
	rest := entry
	var directives strings.Builder
	for {
		trimmed := strings.TrimLeft(rest, " \t\r\n")
		if !strings.HasPrefix(trimmed, "'use ") && !strings.HasPrefix(trimmed, "\"use ") {
			break
		}
		quote := trimmed[0]
		end := strings.IndexByte(trimmed[1:], quote)
		if end < 0 {
			break
		}
		end += 2
		line := trimmed[:end]
		directives.WriteString(line)
		directives.WriteString("\n")
		rest = trimmed[end:]
	}
	if directives.Len() == 0 {
		return block + entry
	}
	return directives.String() + block + strings.TrimLeft(rest, "\r\n")
}
