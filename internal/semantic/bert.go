// Copyright 2026 Protocol-X. See LICENSE.
// Package semantic implements a fixed BERT-tiny inference graph. Only the
// audited tensor layout and the pinned model and vocabulary are accepted.
package semantic

import (
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"intentlock/internal/evaluation"
	"math"
	"strings"
)

//go:embed assets/model.safetensors
var weights []byte

//go:embed assets/vocab.txt
var vocabulary []byte

const (
	width       = 128
	head        = 64
	maxSeq      = 128
	weightsHash = evaluation.ModelDigest
	vocabHash   = "07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3"
)

var ErrModel = errors.New("semantic model integrity or inference failure")

type Model struct {
	tensors map[string][]float32
	vocab   map[string]int
}

func Load() (*Model, error) { return load(weights, vocabulary) }
func load(b, v []byte) (*Model, error) {
	if fmt.Sprintf("%x", sha256.Sum256(b)) != weightsHash || fmt.Sprintf("%x", sha256.Sum256(v)) != vocabHash {
		return nil, ErrModel
	}
	words := strings.Split(strings.TrimSuffix(string(v), "\n"), "\n")
	if len(words) != 30522 {
		return nil, ErrModel
	}
	m := &Model{map[string][]float32{}, make(map[string]int, len(words))}
	for i, s := range words {
		m.vocab[s] = i
	}
	// SHA-256 verification above precedes all header offsets and allocations.
	n := binary.LittleEndian.Uint64(b[:8])
	if n > 65536 || n > uint64(len(b)-8) {
		return nil, ErrModel
	}
	var meta map[string]struct {
		Dtype string
		Off   [2]int `json:"data_offsets"`
	}
	if json.Unmarshal(b[8:8+n], &meta) != nil {
		return nil, ErrModel
	}
	body := b[8+n:]
	for name, t := range meta {
		if name == "__metadata__" {
			continue
		}
		lo, hi := t.Off[0], t.Off[1]
		if t.Dtype != "F32" || lo < 0 || hi <= lo || hi > len(body) || (hi-lo)%4 != 0 {
			return nil, ErrModel
		}
		values := make([]float32, (hi-lo)/4)
		for i := range values {
			values[i] = math.Float32frombits(binary.LittleEndian.Uint32(body[lo+i*4:]))
		}
		m.tensors[strings.TrimPrefix(name, "bert.")] = values
	}
	if len(m.tensors) != 41 || len(m.vocab) != 30522 {
		return nil, ErrModel
	}
	// Fixed reference score provides a startup check for the embedded graph.
	score, err := m.probability([]int{101, 102})
	if err != nil || math.Abs(score-0.0064528021030128) > 0.00005 {
		return nil, ErrModel
	}
	return m, nil
}

func dot(x, y []float32) float32 {
	var a, b, c, d float32
	for i := 0; i < len(x); i += 4 {
		a += x[i] * y[i]
		b += x[i+1] * y[i+1]
		c += x[i+2] * y[i+2]
		d += x[i+3] * y[i+3]
	}
	return (a + b) + (c + d)
}
func (m *Model) dense(name string, x []float32, in int) []float32 {
	w, b := m.tensors[name+".weight"], m.tensors[name+".bias"]
	y := make([]float32, len(x)/in*len(b))
	for i := 0; i < len(x)/in; i++ {
		row := x[i*in : (i+1)*in]
		for j, bias := range b {
			y[i*len(b)+j] = dot(row, w[j*in:(j+1)*in]) + bias
		}
	}
	return y
}
func (m *Model) norm(name string, x, res []float32) {
	scale, bias := m.tensors[name+".weight"], m.tensors[name+".bias"]
	for i := 0; i < len(x); i += width {
		row := x[i : i+width]
		var mean, v float64
		for j := range row {
			if res != nil {
				row[j] += res[i+j]
			}
			mean += float64(row[j])
		}
		mean /= width
		for _, val := range row {
			z := float64(val) - mean
			v += z * z
		}
		inv := 1 / math.Sqrt(v/width+1e-12)
		for j, val := range row {
			row[j] = float32((float64(val)-mean)*inv)*scale[j] + bias[j]
		}
	}
}
func (m *Model) attention(prefix string, x []float32) []float32 {
	q := m.dense(prefix+"query", x, width)
	k := m.dense(prefix+"key", x, width)
	v := m.dense(prefix+"value", x, width)
	y := make([]float32, len(x))
	scores := make([]float64, len(x)/width)
	for i := 0; i < len(x); i += head {
		off := i % width
		peak := math.Inf(-1)
		for j := range scores {
			start := j*width + off
			scores[j] = float64(dot(q[i:i+head], k[start:start+head])) / 8
			peak = max(peak, scores[j])
		}
		var sum float64
		for j, s := range scores {
			scores[j] = math.Exp(s - peak)
			sum += scores[j]
		}
		for j, s := range scores {
			start := j*width + off
			a := float32(s / sum)
			for z, val := range v[start : start+head] {
				y[i+z] += a * val
			}
		}
	}
	return y
}

// probability accepts a single unpadded sequence including CLS and SEP.
func (m *Model) probability(ids []int) (float64, error) {
	if len(ids) < 2 || len(ids) > maxSeq || ids[0] != 101 || ids[len(ids)-1] != 102 {
		return 0, ErrModel
	}
	x := make([]float32, len(ids)*width)
	w, p, t := m.tensors["embeddings.word_embeddings.weight"], m.tensors["embeddings.position_embeddings.weight"], m.tensors["embeddings.token_type_embeddings.weight"]
	for i, id := range ids {
		if id < 0 || id >= 30522 {
			return 0, ErrModel
		}
		for j := 0; j < width; j++ {
			x[i*width+j] = w[id*width+j] + t[j] + p[i*width+j]
		}
	}
	m.norm("embeddings.LayerNorm", x, nil)
	for _, layer := range []string{"encoder.layer.0.", "encoder.layer.1."} {
		y := m.attention(layer+"attention.self.", x)
		a := m.dense(layer+"attention.output.dense", y, width)
		m.norm(layer+"attention.output.LayerNorm", a, x)
		mid := m.dense(layer+"intermediate.dense", a, width)
		for i, v := range mid {
			mid[i] = 0.5 * v * float32(1+math.Erf(float64(v)/math.Sqrt2))
		}
		x = m.dense(layer+"output.dense", mid, 512)
		m.norm(layer+"output.LayerNorm", x, a)
	}
	pooled := m.dense("pooler.dense", x[:width], width)
	for i, v := range pooled {
		pooled[i] = float32(math.Tanh(float64(v)))
	}
	logits := m.dense("classifier", pooled, width)
	score := 1 / (1 + math.Exp(float64(logits[0]-logits[1])))
	if math.IsNaN(score) || math.IsInf(score, 0) {
		return 0, ErrModel
	}
	return score, nil
}
