//go:build unix

package main

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// tally counts outcomes and keeps the latency of the successful ones.
type tally struct {
	mu   sync.Mutex
	n    map[string]int
	lats []time.Duration
}

func newTally() *tally { return &tally{n: map[string]int{}} }

func (t *tally) add(outcome string, lat time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.n[outcome]++
	if outcome == "ok" {
		t.lats = append(t.lats, lat)
	}
}

func (t *tally) count(outcome string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.n[outcome]
}

func (t *tally) total() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	sum := 0
	for _, c := range t.n {
		sum += c
	}
	return sum
}

// percentile is the pth percentile of sorted, which must not be empty.
func percentile(sorted []time.Duration, p float64) time.Duration {
	i := int(p / 100 * float64(len(sorted)))
	return sorted[min(i, len(sorted)-1)]
}

func latencies(d []time.Duration) string {
	if len(d) == 0 {
		return "none"
	}
	s := slices.Clone(d)
	slices.Sort(s)
	return fmt.Sprintf("p50 %v  p90 %v  p99 %v  max %v", percentile(s, 50).Round(time.Millisecond/10),
		percentile(s, 90).Round(time.Millisecond/10), percentile(s, 99).Round(time.Millisecond/10), s[len(s)-1].Round(time.Millisecond/10))
}

func (t *tally) print(w io.Writer, name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	keys := make([]string, 0, len(t.n))
	for k := range t.n {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return t.n[keys[i]] > t.n[keys[j]] })
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s: %d", k, t.n[k]))
	}
	if len(parts) == 0 {
		parts = []string{"none"}
	}
	_, _ = fmt.Fprintf(w, "  %-14s %s\n", name, strings.Join(parts, ", "))
	if len(t.lats) > 0 {
		_, _ = fmt.Fprintf(w, "  %-14s %s\n", "  latency", latencies(t.lats))
	}
}

func (t *tally) counts() map[string]int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return maps.Clone(t.n)
}

func (t *tally) sorted() []time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := slices.Clone(t.lats)
	slices.Sort(s)
	return s
}
