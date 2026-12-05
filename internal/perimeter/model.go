package perimeter

import (
	_ "embed"
	"encoding/json"
	"errors"
	"hash/fnv"
	"math"
)

// weightsJSON is the hand-set prior model, replaced by training output.
//
//go:embed weights.json
var weightsJSON []byte

// Model is a standardized logistic regression over Features.
type Model struct {
	Mean [NumFeatures]float64 `json:"mean"`
	Std  [NumFeatures]float64 `json:"std"`
	W    [NumFeatures]float64 `json:"w"`
	B    float64              `json:"b"`
	AUC  float64              `json:"auc"` // held-out AUC from training; 0 for the hand-set prior
	N    int                  `json:"n"`   // training samples; 0 for the prior
}

// DefaultModel returns the embedded weights.json (//go:embed). Panics if it doesn't parse (build-time asset).
func DefaultModel() *Model {
	var m Model
	if err := json.Unmarshal(weightsJSON, &m); err != nil {
		panic("perimeter: bad weights.json: " + err.Error())
	}
	return &m
}

// Score returns P(agent) in [0,1]: sigmoid(B + Σ W_i·(f_i−Mean_i)/Std_i), with Std_i==0 treated as 1. If f[decoy_hits] > 0 the score is at least 0.95.
func (m *Model) Score(f Features) float64 {
	z := m.B
	for i := range NumFeatures {
		z += m.W[i] * m.zScore(i, f[i])
	}
	s := 1 / (1 + math.Exp(-z))
	if f[8] > 0 && s < 0.95 {
		s = 0.95
	}
	return s
}

// Contributions returns W_i·z_i per feature (for reason text).
func (m *Model) Contributions(f Features) Features {
	var c Features
	for i := range NumFeatures {
		c[i] = m.W[i] * m.zScore(i, f[i])
	}
	return c
}

// zScore standardizes feature i of v, treating a zero std as 1.
func (m *Model) zScore(i int, v float64) float64 {
	std := m.Std[i]
	if std == 0 {
		std = 1
	}
	return (v - m.Mean[i]) / std
}

// Sample is one labeled feature vector (a line of data/sessions.jsonl).
type Sample struct {
	Session  string   `json:"session"`
	Label    string   `json:"label"` // "human" | "agent"
	Features Features `json:"features"`
}

// Train fits a Model: splits by session (≈80/20 by FNV hash of session ID so no session is in both sets; if either set lacks a class, fall back to putting every 5th session of each class in test), standardizes with train mean/std, full-batch gradient descent (lr 0.1, 3000 epochs, L2 1e-3), sets AUC on the test set and N = len(samples). Error if fewer than 2 sessions of either label.
func Train(samples []Sample) (*Model, error) {
	order, idx, label := groupSessions(samples)
	var nHuman, nAgent int
	for _, sid := range order {
		switch label[sid] {
		case "human":
			nHuman++
		case "agent":
			nAgent++
		}
	}
	if nHuman < 2 || nAgent < 2 {
		return nil, errors.New("perimeter: need at least 2 sessions of each label")
	}

	inTest := map[string]bool{}
	for _, sid := range order {
		if fnvHash64(sid)%5 == 0 {
			inTest[sid] = true
		}
	}
	// Both sides must carry both classes; otherwise fall back to every 5th session of
	// each label plus the last of each, so a tiny set still yields a held-out AUC.
	if !splitsBothClasses(order, label, inTest) {
		inTest = map[string]bool{}
		seen := map[string]int{}
		last := map[string]string{}
		for _, sid := range order {
			seen[label[sid]]++
			last[label[sid]] = sid
			if seen[label[sid]]%5 == 0 {
				inTest[sid] = true
			}
		}
		for _, sid := range last {
			inTest[sid] = true
		}
	}
	var trainIdx, testIdx []int
	for _, sid := range order {
		if inTest[sid] {
			testIdx = append(testIdx, idx[sid]...)
		} else {
			trainIdx = append(trainIdx, idx[sid]...)
		}
	}

	var m Model
	m.Mean, m.Std = modelStandardize(samples, trainIdx)
	for i := range NumFeatures {
		if m.Std[i] == 0 {
			m.Std[i] = 1
		}
	}
	m.B, m.W = modelFit(samples, trainIdx, &m)

	scores := make([]float64, 0, len(testIdx))
	agent := make([]bool, 0, len(testIdx))
	for _, i := range testIdx {
		scores = append(scores, m.Score(samples[i].Features))
		agent = append(agent, samples[i].Label == "agent")
	}
	m.AUC = AUC(scores, agent)
	m.N = len(samples)
	return &m, nil
}

// groupSessions returns session IDs in first-seen order with their sample indexes and labels.
func groupSessions(samples []Sample) ([]string, map[string][]int, map[string]string) {
	order := make([]string, 0, len(samples))
	idx := make(map[string][]int, len(samples))
	label := make(map[string]string, len(samples))
	for i, s := range samples {
		if _, ok := idx[s.Session]; !ok {
			order = append(order, s.Session)
			label[s.Session] = s.Label
		}
		idx[s.Session] = append(idx[s.Session], i)
	}
	return order, idx, label
}

// splitsBothClasses reports whether the test set and the train set each hold both labels.
func splitsBothClasses(order []string, label map[string]string, inTest map[string]bool) bool {
	var testHuman, testAgent, trainHuman, trainAgent bool
	for _, sid := range order {
		if inTest[sid] {
			if label[sid] == "agent" {
				testAgent = true
			} else {
				testHuman = true
			}
		} else {
			if label[sid] == "agent" {
				trainAgent = true
			} else {
				trainHuman = true
			}
		}
	}
	return testHuman && testAgent && trainHuman && trainAgent
}

// modelStandardize computes per-feature mean and population std over the given sample indexes.
func modelStandardize(samples []Sample, ids []int) ([NumFeatures]float64, [NumFeatures]float64) {
	var mean, std [NumFeatures]float64
	n := float64(len(ids))
	if n == 0 {
		return mean, std
	}
	for _, i := range ids {
		for j := range NumFeatures {
			mean[j] += samples[i].Features[j]
		}
	}
	for j := range NumFeatures {
		mean[j] /= n
	}
	for _, i := range ids {
		for j := range NumFeatures {
			d := samples[i].Features[j] - mean[j]
			std[j] += d * d
		}
	}
	for j := range NumFeatures {
		std[j] = math.Sqrt(std[j] / n)
	}
	return mean, std
}

// modelFit runs full-batch gradient descent over standardized features.
func modelFit(samples []Sample, ids []int, m *Model) (float64, [NumFeatures]float64) {
	const (
		lr    = 0.1
		epoch = 3000
		l2    = 1e-3
	)
	var w [NumFeatures]float64
	var b float64
	n := float64(len(ids))
	if n == 0 {
		return b, w
	}
	y := make([]float64, len(ids))
	z := make([][NumFeatures]float64, len(ids))
	for k, i := range ids {
		if samples[i].Label == "agent" {
			y[k] = 1
		}
		for j := range NumFeatures {
			z[k][j] = m.zScore(j, samples[i].Features[j])
		}
	}
	for range epoch {
		var gb float64
		var grad [NumFeatures]float64
		for k := range ids {
			linear := b
			for j := range NumFeatures {
				linear += w[j] * z[k][j]
			}
			delta := 1/(1+math.Exp(-linear)) - y[k]
			gb += delta
			for j := range NumFeatures {
				grad[j] += delta * z[k][j]
			}
		}
		b -= lr * gb / n
		for j := range NumFeatures {
			w[j] -= lr * (grad[j]/n + l2*w[j])
		}
	}
	return b, w
}

// fnvHash64 is a 64-bit FNV-1a hash of s.
func fnvHash64(s string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(s))
	return h.Sum64()
}

// AUC is the area under the ROC curve (Mann–Whitney, ties count ½). Returns 0.5 if a class is empty.
func AUC(scores []float64, agent []bool) float64 {
	var pos, neg int
	for _, a := range agent {
		if a {
			pos++
		} else {
			neg++
		}
	}
	if pos == 0 || neg == 0 {
		return 0.5
	}
	var gain float64
	for i, s := range scores {
		if !agent[i] {
			continue
		}
		for j, t := range scores {
			if agent[j] {
				continue
			}
			switch {
			case s > t:
				gain++
			case s == t:
				gain += 0.5
			}
		}
	}
	return gain / float64(pos*neg)
}

// Thresholds are the risk values at which levels 1, 2 and 3 begin.
type Thresholds [3]float64

// DefaultThresholds is {0.5, 0.75, 0.9}.
var DefaultThresholds = Thresholds{0.5, 0.75, 0.9}

// Level maps a risk to a ladder level 0–3.
func Level(risk float64, t Thresholds) int {
	l := 0
	for i := range t {
		if risk >= t[i] {
			l = i + 1
		}
	}
	return l
}
