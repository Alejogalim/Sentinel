package dragnet

// settleAutofix clears Autofix on every finding that Suggest cannot patch, so a
// report never promises a fix the fixer would not produce. Each flagged finding
// is judged on its own: Suggest folds duplicate fixes into the first finding
// that produced them, and a finding folded into another still has a patch.
// Decisions are made on the report as scanned, then written back.
func settleAutofix(root string, fs []Finding) {
	patchable := make([]bool, len(fs))
	for i, f := range fs {
		if !f.Autofix {
			continue
		}
		fixes, err := Suggest(root, Report{Kind: "folder", Findings: fs[i : i+1]})
		patchable[i] = err == nil && hasFixFor(fixes, f.ID)
	}
	for i := range fs {
		if fs[i].Autofix && !patchable[i] {
			fs[i].Autofix = false
			if fs[i].Category == CatSecret && clientSecretFile(locPath(fs[i])) {
				fs[i].Fix = clientSecretFix(root, fs[i])
			}
		}
	}
}

func hasFixFor(fixes []Fix, findingID string) bool {
	for _, fx := range fixes {
		if fx.FindingID == findingID {
			return true
		}
	}
	return false
}
