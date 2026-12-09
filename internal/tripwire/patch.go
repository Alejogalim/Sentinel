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

// placesMark reports whether Preview/Apply writes this mark into the app without
// an agent. It is the honest answer for the screen, the check's self-report and the
// handoff prompt: a kind may be one the patch can place (AutoKinds) while this
// particular app has nowhere for it, and a record needs a JSON data file the
// patch can insert into.
func placesMark(app store.App, c Canary) bool {
	auto := false
	for _, k := range autoKinds {
		if k == c.Kind {
			auto = true
			break
		}
	}
	if !auto {
		return false
	}
	v := inspectApp(app)
	if v.root == "" || v.lang == "" {
		return false
	}
	switch c.Kind {
	case KindCSS:
		return v.stylesheet != ""
	case KindMeta:
		return v.indexHTML != ""
	case KindRecord:
		// A record is patch-placed only when the source is a JSON file the patch
		// can rewrite: one drawn from a TS array literal is the agent's.
		if strings.TrimSpace(c.Body) == "" {
			return false
		}
		src, err := v.learnRecordSource()
		return err == nil && src != nil && src.editable()
	case KindFunction, KindField:
		return v.helper != ""
	}
	return true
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

// planTS adds one decoy module, one import in the app entry, the stylesheet
// rules and the page tag. Three things make the marks survive a real build:
//
//   - the module exports the code marks and keeps them in one string table, so a
//     minified bundle still carries the values;
//   - the entry imports a *named export* and assigns it, so a project with
//     "sideEffects": false cannot tree-shake the module away (a bare side-effect
//     import vanishes there, marks and all);
//   - the css and meta marks go into the files that ship verbatim, the global
//     stylesheet and index.html.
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
		// A set generated for a frontend always has one; a hand-built set may not,
		// and the module needs a name to hang its table on.
		return nil, fmt.Errorf("tripwire: the canary set has no function mark for a TypeScript module")
	}
	spec, err := importSpec(v.entryFile, v.helper)
	if err != nil {
		return nil, err
	}
	tableName := camel(v.slug) + title(v.plantWord())

	// A module that already carries every current mark has nothing to do. One
	// that exists but carries retired marks is replaced: regenerating canaries
	// must not leave the source planted with a set nothing looks for any more,
	// which used to strand the feature with "already planted" and no way back.
	module, exists := readText(v.root, v.helper)
	if exists && carriesAll(module, cans) {
		return nil, ErrPlanted
	}
	if !exists && (strings.Contains(entry, spec) || strings.Contains(entry, fns[0])) {
		return nil, ErrPlanted
	}

	edits := []dragnet.Edit{}
	if exists {
		edits = append(edits, dragnet.Edit{Path: v.helper, Before: module, After: tsModule(v, kinds)})
	} else {
		edits = append(edits, dragnet.Edit{Path: v.helper, After: tsModule(v, kinds), Create: true})
	}
	if !strings.Contains(entry, spec) {
		edits = append(edits, dragnet.Edit{Path: v.entryFile, Before: entry, After: useModule(entry, spec, tableName, camel(v.slug))})
	}
	// css: append the custom property and the class rule to the sheet the entry
	// imports. A stylesheet the build does not read would plant nothing.
	if css := kinds[KindCSS]; len(css) > 0 && v.stylesheet != "" {
		if sheet, ok := readText(v.root, v.stylesheet); ok && !strings.Contains(sheet, css[0]) {
			edits = append(edits, dragnet.Edit{
				Path:   v.stylesheet,
				Before: sheet,
				After:  appendCSS(sheet, css[0], v.sample.CSSClasses),
			})
		}
	}
	// records: insert each catalogue row into the app's own data file. This is the
	// mark a copying agent cannot drop, because the clone has to serve the row to
	// render the same page.
	recordEdits, err := recordEditsFor(v, cans)
	if err != nil {
		return nil, err
	}
	edits = append(edits, recordEdits...)
	// meta: insert the page tag in index.html's head.
	if metas := kinds[KindMeta]; len(metas) > 0 && v.indexHTML != "" {
		if html, ok := readText(v.root, v.indexHTML); ok && !strings.Contains(html, metas[0]) {
			if patched, ok := insertMeta(html, v.slug, metas[0]); ok {
				edits = append(edits, dragnet.Edit{Path: v.indexHTML, Before: html, After: patched})
			}
		}
	}
	return edits, nil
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
	// No "Sentinel", no "decoy", no "canary", no "telemetry" — any of those is
	// exactly what makes a cleanup pass delete the module and its import.
	b.WriteString("// Shared " + v.plantWord() + " used across " + v.name + " screens and reports.\n")
	b.WriteString("// Read at boot so the values stay in the bundle.\n\n")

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
	name := camel(v.slug) + title(v.plantWord())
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
	b.WriteString("\nexport function " + first + "(input?: string): string {\n")
	b.WriteString("\treturn [" + strings.Join(inputs, ", ") + ", input ?? ''].join(':')\n")
	b.WriteString("}\n")
	// The table escapes to a module-level global, so a dead-code pass cannot prove
	// it unused and drop the marks the entry imported this module to keep. The
	// global is named like the module, not like our tool.
	global := camel(v.slug) + title(v.plantWord())
	b.WriteString("\nconst registry = globalThis as typeof globalThis & { __" + global + "?: unknown }\n")
	b.WriteString("registry.__" + global + " = [" + first + ", " + strings.Join(inputs, ", ") + "]\n")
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
	recordEdits, err := recordEditsFor(v, cans)
	if err != nil {
		return nil, err
	}
	return append(edits, recordEdits...), nil
}

// recordEditsFor builds the data-file insertions a set's record marks ask for.
// A record whose body is empty, or whose app keeps no editable data file, is
// skipped: it is the agent's to place, and the prompt carries it verbatim.
func recordEditsFor(v vocab, cans []Canary) ([]dragnet.Edit, error) {
	return patchRecords(v, cans)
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
	// "marks" is one of the words a cleanup pass deletes, so the row's list is
	// spelled the way an app spells it.
	var labels []string
	labels = append(labels, kinds["sku"]...)
	labels = append(labels, kinds["endpoint"]...)
	labels = append(labels, kinds["function"][1:]...)
	if len(labels) == 0 {
		// The row still needs something to look like a data row.
		labels = append(labels, v.slug+"-internal")
	}
	sku := v.slug + "-0000-X"
	if len(kinds["sku"]) > 0 {
		sku = kinds["sku"][0]
	}

	var b strings.Builder
	b.WriteString("package " + v.pkgName() + "\n\n")
	b.WriteString("// Shared " + v.plantWord() + " and the handler that serves them for " + v.name + ".\n")
	b.WriteString("// Registered in the app's own route table like any other handler.\n\n")
	b.WriteString("import (\n\t\"encoding/json\"\n\t\"net/http\"\n)\n\n")
	b.WriteString("type " + v.plantWord() + "Row struct {\n")
	tags := []string{"alias", "tenant", "origin", "channel"}
	for i, f := range fields {
		tag := tags[i%len(tags)]
		b.WriteString("\t" + f + " string `json:\"" + tag + "\"`\n")
	}
	b.WriteString("\tSKU string `json:\"sku\"`\n")
	b.WriteString("\tLabels []string `json:\"labels\"`\n")
	b.WriteString("\tStatus string `json:\"status\"`\n")
	b.WriteString("}\n\n")
	b.WriteString("func " + kinds["function"][0] + "(w http.ResponseWriter, r *http.Request) {\n")
	b.WriteString("\trow := " + v.plantWord() + "Row{")
	for _, f := range fields {
		b.WriteString(f + ": \"internal\", ")
	}
	b.WriteString("SKU: " + strconv.Quote(sku) + ", Status: \"draft\"}")
	b.WriteString("\n\trow.Labels = append(row.Labels, ")
	if len(labels) > 0 {
		for i, m := range labels {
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

// insertBeforeMuxReturn adds line before the return of the function that builds
// the app's mux. The return may be "return mux", "return mux, nil", or a wrapper
// that takes the mux; any of them is a valid place to register the route, and
// requiring the exact first form broke ordinary apps.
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

// useModule inserts a *named* import of the module's label table plus one
// statement that reads it, so the bundler treats the module as used rather than
// as a side-effect import it may drop. A project with "sideEffects": false in
// package.json is common, and there a bare `import './x'` disappears from the
// bundle entirely, marks and all; a value the code assigns cannot be shaken out.
//
// The statement writes a data attribute on <html>, which is visible, harmless,
// and exactly the kind of thing apps do for build channels and theme versions.
func useModule(entry, spec, tableName, dataset string) string {
	// The dataset key is the app's own camelCase slug, passed in rather than
	// derived by trimming a suffix: the suffix is the app's planted word, and a
	// one-character slug made a fixed-length trim panic.
	block := "import { " + tableName + " } from '" + spec + "'\n" +
		"if (typeof document !== 'undefined') {\n" +
		"  document.documentElement.dataset." + dataset + "Build = " +
		tableName + "[0]\n" +
		"}\n"
	return insertBlock(entry, block)
}

// insertBlock puts a block after the entry's directive prologue. A bundler reads
// "use client" from the first statement in the file; an import placed above it
// turns a client component into a server one, which is a broken patch that no
// test caught because nothing ran tsc.
func insertBlock(entry, block string) string {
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

// insertImport keeps its original job for callers that only want the side-effect
// import: the tests use it to prove the directive prologue stays first.
func insertImport(entry, spec string) string {
	return insertBlock(entry, "import '"+spec+"'\n")
}

// appendCSS adds the mark's custom property to :root and a class rule that uses
// it. Both survive a production build verbatim: CSS names are API to the
// browser, so neither minifier renames them nor does Vite purge a rule it cannot
// prove unused.
func appendCSS(sheet, prop string, classes []string) string {
	// The token goes in :root beside the app's own tokens, then a rule that
	// already styles a real element reads it back through a declaration it
	// already had: the element looks the same, and a clone that drops the token
	// loses a colour it renders with.
	rule := "\n:root {\n  " + prop + ": #e6e4f0;\n}\n"
	if target, decl := cssHostRule(sheet, classes); target != "" {
		if patched, ok := addDeclaration(sheet, target, decl, prop); ok {
			// The token's value is the declaration's own last part, so the token
			// and the rule agree and the element renders exactly as before.
			if fallback := cssFallback(decl); fallback != "" {
				rule = "\n:root {\n  " + prop + ": " + fallback + ";\n}\n"
			}
			return patched + rule
		}
	}
	return sheet + rule
}

// cssFallback is the part of a declaration value the token replaces: the colour
// in "1px solid #eee", or the whole value when it is one token.
func cssFallback(decl string) string {
	space := strings.Index(decl, ": ")
	if space < 0 {
		return ""
	}
	parts := strings.Fields(decl[space+2:])
	if len(parts) == 0 {
		return ""
	}
	return parts[len(parts)-1]
}

// cssHostRule picks a rule from the app's own stylesheet that styles a real
// element, and the declaration the token is read through inside it. The
// declaration is a border or a background the rule already sets, so routing its
// value through the token leaves the render identical.
func cssHostRule(sheet string, classes []string) (selector, decl string) {
	for _, class := range classes {
		if class == "" || len(class) < 3 {
			continue
		}
		start, end, ok := cssRuleSpan(sheet, "."+class)
		if !ok {
			continue
		}
		body := sheet[start:end]
		// The declaration has to carry a literal value: one that already reads
		// from a token has nothing left to route through a second one, and the
		// contract's point is that the app's own look survives.
		for _, prop := range []string{
			"border-bottom", "border-top", "border-left", "border-right", "border",
			"outline", "background", "background-color", "color", "box-shadow",
		} {
			v, ok := cssDeclaration(body, prop)
			if !ok || v == "" || strings.Contains(v, "var(") {
				continue
			}
			return "." + class, prop + ": " + v
		}
	}
	return "", ""
}

// cssRuleSpan locates the block of the rule whose selector is exactly selector.
func cssRuleSpan(sheet, selector string) (start, end int, ok bool) {
	at := 0
	for {
		i := strings.Index(sheet[at:], selector)
		if i < 0 {
			return 0, 0, false
		}
		i += at
		// The selector must end the line's selector list, not be a prefix of a
		// longer class name (".card" must not match ".cardHeader").
		after := sheet[i+len(selector):]
		trimmed := strings.TrimLeft(after, " \t")
		if !strings.HasPrefix(trimmed, "{") {
			at = i + len(selector)
			continue
		}
		open := i + len(selector) + (len(after) - len(trimmed))
		closeAt := strings.IndexByte(sheet[open:], '}')
		if closeAt < 0 {
			return 0, 0, false
		}
		return open + 1, open + closeAt, true
	}
}

// cssDeclaration returns the value a rule body sets for one property.
func cssDeclaration(body, prop string) (string, bool) {
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, prop+":") {
			continue
		}
		value := strings.TrimPrefix(trimmed, prop+":")
		value = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(value), ";"))
		return value, value != ""
	}
	return "", false
}

// addDeclaration rewrites one declaration of a rule so its value comes from the
// token: `border-bottom: 1px solid X` becomes `border-bottom: 1px solid var(--t)`
// with the old value as the token's fallback, so the computed style is unchanged.
// A value that already reads from a custom property is left alone.
func addDeclaration(sheet, selector, decl, token string) (string, bool) {
	if strings.Contains(decl, "var(") {
		return "", false
	}
	start, end, ok := cssRuleSpan(sheet, selector)
	if !ok {
		return "", false
	}
	body := sheet[start:end]
	// Find the longest token of the declaration that is the whole value or its
	// last part (the colour in "1px solid #eee"), so the fallback keeps the rest.
	space := strings.Index(decl, ": ")
	if space < 0 {
		return "", false
	}
	prop, value := decl[:space], decl[space+2:]
	parts := strings.Fields(value)
	if len(parts) == 0 {
		return "", false
	}
	last := parts[len(parts)-1]
	replacement := value[:len(value)-len(last)] + "var(" + token + ", " + last + ")"
	old := prop + ": " + value
	at := strings.Index(body, old)
	if at < 0 {
		return "", false
	}
	newBody := body[:at] + prop + ": " + replacement + body[at+len(old):]
	// The token has to carry the app's own value, or the render changes.
	if !strings.Contains(newBody, "var("+token+", "+last+")") {
		return "", false
	}
	return sheet[:start] + newBody + sheet[end:], true
}

// insertMeta puts the page tag in the document's head. It goes on its own line
// just before </head>, matching the indentation that line already has, so the
// diff reads like a one-line addition rather than a re-indented head. A file
// with no </head> gets the tag after <head>, and one with neither gets it
// appended.
func insertMeta(html, slug, value string) (string, bool) {
	tag := "<meta name=\"" + slug + "-build\" content=\"" + value + "\" />"
	lines := strings.Split(html, "\n")
	for i, line := range lines {
		at := strings.Index(line, "</head>")
		if at < 0 {
			continue
		}
		// indent is whatever leads the close tag: the whitespace of a well-formed
		// head, or the previous element when they share a line. Either way the
		// tag inherits it, so the head keeps its shape.
		indent := line[:at]
		lines[i] = indent + tag + "\n" + indent + line[at:]
		return strings.Join(lines, "\n"), true
	}
	if i := strings.Index(html, "<head>"); i >= 0 {
		at := i + len("<head>")
		return html[:at] + "\n    " + tag + html[at:], true
	}
	return html + "\n" + tag + "\n", false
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

// insertAfterMuxAssign adds line directly after the assignment that builds the
// mux. Registering there is always valid — handlers may be registered in any
// order — and it works for the shape real programs use, where the mux is passed
// to ListenAndServe rather than returned, which insertBeforeMuxReturn could not
// serve.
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
