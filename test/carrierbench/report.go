package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"slices"
	"text/tabwriter"
)

// report prints a line for each variant in each network: the median of its
// runs, with the least and the most. The delays' percentiles are each run's
// own, so that their spread is the runs'.
func report(w io.Writer, files []string) error {
	type key struct {
		scenario string
		up, down int
		variant  string
	}
	runs := map[key][]result{}
	var order []key
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			return err
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(nil, 16<<20)
		for sc.Scan() {
			var r result
			if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
				return fmt.Errorf("%s: %w", f, err)
			}
			k := key{r.Scenario, r.Up, r.Down, r.Variant}
			if _, ok := runs[k]; !ok {
				order = append(order, k)
			}
			runs[k] = append(runs[k], r)
		}
		_ = fh.Close()
		if err := sc.Err(); err != nil {
			return err
		}
	}
	// Networks in the order they were run, variants by name.
	first := map[[3]any]int{}
	for i, k := range order {
		n := [3]any{k.scenario, k.up, k.down}
		if _, ok := first[n]; !ok {
			first[n] = i
		}
	}
	keys := slices.SortedFunc(maps.Keys(runs), func(a, b key) int {
		if d := first[[3]any{a.scenario, a.up, a.down}] - first[[3]any{b.scenario, b.up, b.down}]; d != 0 {
			return d
		}
		if a.variant < b.variant {
			return -1
		}
		return 1
	})

	tw := tabwriter.NewWriter(w, 2, 8, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "network\tflows\tvariant\truns\tup Mbit/s\tdown Mbit/s\tp50 ms\tp95 ms\tp99 ms\tCPU s/GB client\tserver\tpeak MB client\tserver\tfailed")
	errs := map[string]int{}
	for _, k := range keys {
		var ok []result
		failed := 0
		for _, r := range runs[k] {
			if r.Err != "" || len(r.Latency) == 0 {
				failed++
				errs[fmt.Sprintf("%s %d+%d %s: %s", k.scenario, k.up, k.down, k.variant, r.Err)]++
				continue
			}
			ok = append(ok, r)
		}
		col := func(digits int, f func(result) float64) string {
			v := make([]float64, 0, len(ok))
			for _, r := range ok {
				v = append(v, f(r))
			}
			if len(v) == 0 {
				return "-"
			}
			slices.Sort(v)
			return fmt.Sprintf("%.*f (%.*f-%.*f)", digits, percentile(v, 50), digits, v[0], digits, v[len(v)-1])
		}
		_, _ = fmt.Fprintf(tw, "%s\t%d+%d\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\n", k.scenario, k.up, k.down, k.variant, len(ok),
			col(0, func(r result) float64 { return r.UpMbps }),
			col(0, func(r result) float64 { return r.DownMbps }),
			col(0, func(r result) float64 { return r.delay(50) }),
			col(0, func(r result) float64 { return r.delay(95) }),
			col(0, func(r result) float64 { return r.delay(99) }),
			col(1, func(r result) float64 { return r.Client.CPU }),
			col(1, func(r result) float64 { return r.Server.CPU }),
			col(0, func(r result) float64 { return float64(r.Client.RSS) / 1e6 }),
			col(0, func(r result) float64 { return float64(r.Server.RSS) / 1e6 }),
			failed)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	for _, e := range slices.Sorted(maps.Keys(errs)) {
		_, _ = fmt.Fprintf(w, "%d times: %s\n", errs[e], e)
	}
	return nil
}

// delay is a percentile of the run's delays, in milliseconds. A request that
// was never answered is later than any.
func (r result) delay(p float64) float64 {
	v := slices.Clone(r.Latency)
	for range r.Lost {
		v = append(v, math.Inf(1))
	}
	slices.Sort(v)
	return percentile(v, p)
}

// percentile is the nearest-rank percentile of sorted v.
func percentile(v []float64, p float64) float64 {
	i := int(math.Ceil(p/100*float64(len(v)))) - 1
	return v[min(max(i, 0), len(v)-1)]
}
