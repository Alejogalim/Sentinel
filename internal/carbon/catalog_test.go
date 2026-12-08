package carbon

import (
	"strings"
	"testing"
)

func TestCatalogHasEveryTechnique(t *testing.T) {
	want := []string{
		TechServerLogic, TechSecrets, TechAPIAuthz, TechAPIShape, TechRateLimit,
		TechSourcemaps, TechJSStrings, TechJSIsolate, TechWASM, TechGoGarble,
		TechRustStrip, TechTauriCore, TechElectronFuses, TechDotnetAOT,
		TechJVMR8, TechFlutterObf, TechPyArmor,
	}
	got := Catalog()
	if len(got) != len(want) {
		t.Fatalf("Catalog() has %d techniques, want %d", len(got), len(want))
	}
	seen := map[string]bool{}
	for _, id := range want {
		seen[id] = false
	}
	for _, tech := range got {
		if _, ok := seen[tech.ID]; !ok {
			t.Fatalf("Catalog() returned unknown id %q", tech.ID)
		}
		if seen[tech.ID] {
			t.Fatalf("Catalog() returned id %q twice", tech.ID)
		}
		seen[tech.ID] = true
	}
	for id, found := range seen {
		if !found {
			t.Errorf("Catalog() is missing %s", id)
		}
	}
}

func TestCatalogEntriesAreComplete(t *testing.T) {
	stacks := map[string]bool{
		StackWeb: true, StackNode: true, StackGo: true, StackRust: true,
		StackPython: true, StackDotnet: true, StackJVM: true, StackFlutter: true,
		StackElectron: true, StackTauri: true,
	}
	levels := map[string]bool{LevelHigh: true, LevelMedium: true, LevelLow: true}
	gates := map[string]bool{GateBuild: true, GateTests: true, GateSmoke: true, GatePackage: true}
	for _, tech := range Catalog() {
		if tech.Title == "" || tech.Why == "" || tech.Protects == "" || tech.RiskNote == "" {
			t.Errorf("%s has an empty plain-language field", tech.ID)
		}
		if len(tech.Title) > 80 {
			t.Errorf("%s title is too long to read: %q", tech.ID, tech.Title)
		}
		if len(tech.Stacks) == 0 {
			t.Errorf("%s applies to no stack", tech.ID)
		}
		for _, s := range tech.Stacks {
			if !stacks[s] {
				t.Errorf("%s has unknown stack %q", tech.ID, s)
			}
		}
		if !levels[tech.Strength] || !levels[tech.Risk] {
			t.Errorf("%s strength/risk are %q/%q, want high|medium|low", tech.ID, tech.Strength, tech.Risk)
		}
		if len(tech.Steps) == 0 {
			t.Errorf("%s has no steps", tech.ID)
		}
		if len(tech.Verify) == 0 {
			t.Errorf("%s proves nothing", tech.ID)
		}
		for _, g := range tech.Verify {
			if !gates[g] {
				t.Errorf("%s verifies with unknown gate %q", tech.ID, g)
			}
		}
		if got, ok := TechniqueByID(tech.ID); !ok || got.ID != tech.ID {
			t.Errorf("TechniqueByID(%q) did not round-trip", tech.ID)
		}
	}
	if _, ok := TechniqueByID("C-invented"); ok {
		t.Fatal("TechniqueByID accepted an id that is not in the catalog")
	}
}

func TestCatalogCoversEveryStack(t *testing.T) {
	for _, stack := range []string{
		StackWeb, StackNode, StackGo, StackRust, StackPython,
		StackDotnet, StackJVM, StackFlutter, StackElectron, StackTauri,
	} {
		found := false
		for _, tech := range Catalog() {
			for _, s := range tech.Stacks {
				if s == stack {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("no technique applies to stack %q", stack)
		}
	}
}

func TestCatalogSafeJSObfuscationProfile(t *testing.T) {
	tech, ok := TechniqueByID(TechJSStrings)
	if !ok {
		t.Fatal("C-js-strings is missing")
	}
	steps := strings.ToLower(strings.Join(tech.Steps, " "))
	for _, want := range []string{
		"browser-no-eval", "stringarray", "rotate", "shuffle", "base64",
		"mangled", "selfdefending", "debugprotection", "renameglobals",
		"renameproperties", "vendor",
	} {
		if !strings.Contains(steps, want) {
			t.Errorf("C-js-strings steps do not mention %q", want)
		}
	}
	if tech.Strength != LevelLow {
		t.Errorf("C-js-strings strength is %q; the research says low-medium at best", tech.Strength)
	}
}

func TestCatalogTheater(t *testing.T) {
	want := []string{
		"minify-only", "code-splitting", "css-protection", "license-headers",
		"debug-protection", "domain-lock", "devtools-blocking", "fake-encryption",
		"packaging-as-protection", "client-license-checks",
	}
	got := Theater()
	if len(got) != len(want) {
		t.Fatalf("Theater() has %d entries, want %d", len(got), len(want))
	}
	seen := map[string]bool{}
	for _, r := range got {
		if r.ID == "" || r.Title == "" || r.Reason == "" {
			t.Errorf("theater entry %q is incomplete", r.ID)
		}
		if !strings.HasSuffix(strings.TrimSpace(r.Reason), ".") {
			t.Errorf("theater %q reason is not one sentence: %q", r.ID, r.Reason)
		}
		if seen[r.ID] {
			t.Errorf("theater id %q appears twice", r.ID)
		}
		seen[r.ID] = true
		if _, ok := TechniqueByID(r.ID); ok {
			t.Errorf("theater id %q is also a catalog technique", r.ID)
		}
	}
	for _, id := range want {
		if !seen[id] {
			t.Errorf("Theater() is missing %q", id)
		}
	}
}

func TestCatalogReturnsCopies(t *testing.T) {
	first := Catalog()
	first[0].Steps[0] = "mutated"
	first[0].Stacks[0] = "mutated"
	second := Catalog()
	if second[0].Steps[0] == "mutated" || second[0].Stacks[0] == "mutated" {
		t.Fatal("Catalog() shares its slices with callers")
	}
	if len(Theater()) != len(Theater()) {
		t.Fatal("Theater() is not stable")
	}
}
