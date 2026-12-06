package perimeter

import (
	"math"
	"testing"
)

func TestLevel(t *testing.T) {
	cases := []struct {
		risk float64
		want int
	}{
		{0, 0}, {0.49, 0}, {0.5, 1}, {0.74, 1}, {0.75, 2}, {0.89, 2}, {0.9, 3}, {1, 3},
	}
	for _, c := range cases {
		if got := Level(c.risk, DefaultThresholds); got != c.want {
			t.Errorf("Level(%v) = %d, want %d", c.risk, got, c.want)
		}
	}
	if got := Level(0.5, Thresholds{0.6, 0.8, 0.95}); got != 0 {
		t.Errorf("Level with custom thresholds = %d, want 0", got)
	}
}

func TestScoreAndContributions(t *testing.T) {
	var m Model
	m.Std = [NumFeatures]float64{1, 2, 1, 1, 1, 1, 1, 1, 1, 1}
	m.W = [NumFeatures]float64{2, 1, 0, 0, 0, 0, 0, 0, 0, 0}
	m.B = -1

	f := Features{3, 4}
	z := -1 + 2*(3-m.Mean[0]) + 1*(4-m.Mean[1])/2
	if want := 1 / (1 + math.Exp(-z)); math.Abs(m.Score(f)-want) > 1e-9 {
		t.Fatalf("Score = %v, want %v", m.Score(f), want)
	}
	c := m.Contributions(f)
	l1Near(t, "contribution 0", c[0], 6)
	l1Near(t, "contribution 1", c[1], 2)
	l1Near(t, "contribution 2", c[2], 0)

	// Std 0 is treated as 1, so a huge value still saturates rather than dividing by zero.
	m.Std[2] = 0
	m.W[2] = 100
	if s := m.Score(Features{0, 0, 5}); s != 1 {
		t.Fatalf("zero std score = %v, want 1", s)
	}

	// Any decoy hit floors the score at 0.95.
	var low Model
	if s := low.Score(Features{}); s != 0.5 {
		t.Fatalf("zero model score = %v, want 0.5", s)
	}
	decoy := Features{}
	decoy[8] = 1
	if s := low.Score(decoy); s != 0.95 {
		t.Fatalf("decoy score = %v, want 0.95", s)
	}
}

func TestDefaultModelLoads(t *testing.T) {
	m := DefaultModel()
	if m.N <= 0 || m.AUC <= 0 {
		t.Fatalf("embedded model N=%d AUC=%v, want a trained model", m.N, m.AUC)
	}
	for i, name := range FeatureNames {
		if name == "" {
			t.Fatalf("feature %d unnamed", i)
		}
	}
	// Behavioral shape, not individual weights (the trained vector carries the data's own
	// signs): a session with throughput, sequential paging, no assets, no beacon and a
	// headless fingerprint scores at the top of the ladder; an ordinary human page view
	// stays far below the first threshold.
	agent := Features{20, 0.5, 2, 0.4, 0, 1, 0, 1, 0, 1}
	if s := m.Score(agent); s < 0.9 {
		t.Fatalf("agent-like features score %v, want ≥0.9", s)
	}
	human := Features{1, 1, 0, 0.6, 0, 0, 0.8, 0, 0, 0}
	if s := m.Score(human); s >= DefaultThresholds[0] {
		t.Fatalf("human-like features score %v, want below %v", s, DefaultThresholds[0])
	}
}

func TestAUC(t *testing.T) {
	cases := []struct {
		scores []float64
		agent  []bool
		want   float64
	}{
		{[]float64{0.9, 0.8, 0.2, 0.1}, []bool{true, true, false, false}, 1},
		{[]float64{0.1, 0.2, 0.8, 0.9}, []bool{true, true, false, false}, 0},
		{[]float64{0.5, 0.5, 0.5, 0.5}, []bool{true, false, true, false}, 0.5},
		{[]float64{0.5, 0.6, 0.7, 0.4}, []bool{true, false, true, false}, 0.75},
		{[]float64{0.5, 0.6}, []bool{true, true}, 0.5},
		{nil, nil, 0.5},
	}
	for i, c := range cases {
		if got := AUC(c.scores, c.agent); math.Abs(got-c.want) > 1e-9 {
			t.Errorf("case %d: AUC = %v, want %v", i, got, c.want)
		}
	}
}

// l1Samples builds n sessions per label with clearly separated features.
func l1Samples(n int) []Sample {
	var out []Sample
	for i := range n {
		human := Features{
			float64(40 + 2*i), 0.5 + float64(i%3)/10, 1 + float64(i%4)/10,
			2.5, 0, 0, 0.9, 0, 0, 0,
		}
		agent := Features{
			float64(10 + i), 0.8, 2.4, 0, 0, 1, 0, 1, 0, float64(i%2) * 0.5,
		}
		out = append(out,
			Sample{Session: l1SessionID("h", i), Label: "human", Features: human},
			Sample{Session: l1SessionID("h", i), Label: "human", Features: human},
			Sample{Session: l1SessionID("a", i), Label: "agent", Features: agent},
			Sample{Session: l1SessionID("a", i), Label: "agent", Features: agent},
		)
	}
	return out
}

// l1SessionID names a synthetic session so its FNV bucket is stable across runs.
func l1SessionID(kind string, i int) string {
	return "sess-" + kind + "-" + string(rune('a'+i))
}

func TestTrainSeparatesClasses(t *testing.T) {
	samples := l1Samples(12)
	m, err := Train(samples)
	if err != nil {
		t.Fatalf("Train: %v", err)
	}
	if m.N != len(samples) {
		t.Fatalf("N = %d, want %d", m.N, len(samples))
	}
	if m.AUC <= 0.9 {
		t.Fatalf("held-out AUC = %v, want > 0.9", m.AUC)
	}
	probe := l1Samples(1)
	if s := m.Score(probe[0].Features); s >= 0.5 {
		t.Fatalf("human score = %v, want < 0.5", s)
	}
	if s := m.Score(probe[2].Features); s <= 0.5 {
		t.Fatalf("agent score = %v, want > 0.5", s)
	}
	for i, mean := range m.Mean {
		if math.IsNaN(mean) || math.IsInf(mean, 0) {
			t.Errorf("feature %q has a non-finite mean: %v", FeatureNames[i], mean)
		}
	}
}

func TestTrainRejectsThinClasses(t *testing.T) {
	samples := []Sample{
		{Session: "one-h", Label: "human", Features: Features{1}},
		{Session: "one-a", Label: "agent", Features: Features{2}},
	}
	if _, err := Train(samples); err == nil {
		t.Fatal("Train with 1 session per class: want error")
	}
	if _, err := Train(nil); err == nil {
		t.Fatal("Train with no samples: want error")
	}
}
