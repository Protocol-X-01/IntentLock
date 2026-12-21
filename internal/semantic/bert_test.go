// Copyright 2026 Protocol-X. See LICENSE.
package semantic

import (
	"encoding/json"
	"math"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestReference(t *testing.T) {
	m, e := Load()
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile("testdata/reference.json")
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct {
		Text        string
		IDs         []int
		Probability float64
	}
	if e = json.Unmarshal(data, &cases); e != nil || len(cases) != 12 {
		t.Fatal("missing reference", e)
	}
	var worst float64
	for _, tc := range cases {
		ids, _ := m.tokens(tc.Text)
		ids = append(append([]int{101}, ids...), 102)
		if !slices.Equal(ids, tc.IDs) {
			t.Errorf("%q %v != %v", tc.Text, ids, tc.IDs)
			continue
		}
		p, e := m.probability(ids)
		delta := math.Abs(p - tc.Probability)
		worst = max(worst, delta)
		if e != nil || delta > 0.00005 || math.IsNaN(p) {
			t.Errorf("%q %.8g != %.8g %v", tc.Text, p, tc.Probability, e)
		}
	}
	t.Logf("maximum absolute probability error %.9g", worst)
}
func TestIntegrity(t *testing.T) {
	if _, e := load(weights[1:], vocabulary); e == nil {
		t.Fatal("accepted truncated model")
	}
	bad := slices.Clone(vocabulary)
	bad[42] ^= 1
	if _, e := load(weights, bad); e == nil {
		t.Fatal("accepted changed vocabulary")
	}
	m, e := Load()
	if e != nil {
		t.Fatal(e)
	}
	for _, ids := range [][]int{nil, {101, 30522, 102}, {101, -1, 102}, {101, 1}, make([]int, 129)} {
		if _, e := m.probability(ids); e == nil {
			t.Fatal("invalid tokens")
		}
	}
}
func TestCoverage(t *testing.T) {
	m, e := Load()
	if e != nil {
		t.Fatal(e)
	}
	for _, c := range []struct {
		s               string
		budget, windows int
		partial         bool
	}{
		{"ordinary text", 0, 0, true}, {"a", 3, 1, false}, {strings.Repeat("a ", 126), 128, 1, false}, {strings.Repeat("a ", 127), 128, 1, true},
		{strings.Repeat("a ", 127), 200, 2, false}, {strings.Repeat("a ", 500), JobTokens, 4, true}, {strings.Repeat("x", 6000), 100, 1, true}, {"\x00", 100, 1, true}, {"🗂", 128, 1, true},
	} {
		r, e := m.Scan([]byte(c.s), c.budget)
		if e != nil || r.Partial != c.partial || r.Windows != c.windows || r.Cost > c.budget {
			t.Errorf("coverage %v %v", r, e)
		}
	}
}
func BenchmarkInference(b *testing.B) {
	m, e := Load()
	if e != nil {
		b.Fatal(e)
	}
	data := []byte(strings.Repeat("a ", 126))
	b.ReportAllocs()
	for b.Loop() {
		if _, e := m.Scan(data, 128); e != nil {
			b.Fatal(e)
		}
	}
}
func FuzzTokens(f *testing.F) {
	m, e := Load()
	if e != nil {
		f.Fatal(e)
	}
	f.Add("example words")
	f.Add("你好\x00\xff")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > MaxBytes {
			return
		}
		ids, _ := m.tokens(s)
		for _, id := range ids {
			if id < 0 || id >= 30522 || id == 101 || id == 102 {
				t.Fatal(id)
			}
		}
	})
}
