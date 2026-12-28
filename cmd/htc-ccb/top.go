package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	ccbserver "github.com/bbockelm/golang-ccb"
	"github.com/htcondor/golang-htcondor/config"
	"golang.org/x/term"
)

const topUsage = `Usage: htc-ccb top [options]

Shows what the broker running on this host is doing, and who with. Run it as
the broker's user, or root.

While it runs:  b  group the rows by the next of address, network, asn, class
                s  sort by the next column     r  the previous one
                q  quit

Options:
`

// runTop is `htc-ccb top`.
func runTop(args []string) error {
	fs := flag.NewFlagSet("htc-ccb top", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), topUsage)
		fs.PrintDefaults()
	}
	by := fs.String("by", string(ccbserver.ByAddress), "what a row is: address, network (a /24, or a /48 for IPv6), asn or class")
	sortBy := fs.String("sort", "daemons", "column to sort by: "+strings.Join(ccbserver.ActivitySorts, ", "))
	rows := fs.Int("n", 0, "most rows to show; 0 is all of them, or a screenful while refreshing")
	interval := fs.Duration("interval", 2*time.Second, "time between refreshes")
	once := fs.Bool("once", false, "print one report and exit; the default when the output is not a terminal")
	asJSON := fs.Bool("json", false, "print one report as JSON and exit")
	ccbid := fs.String("ccbid", "", "print what the broker knows of this ccbid (a number, or a contact it gave out) and exit")
	socket := fs.String("socket", "", "the broker's socket; CCB_TOP_SOCKET, or "+topSocketName+" in LOG, by default")
	localName := fs.String("local-name", "", "the broker's HTCondor local-name, if it was started with one")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("top: unexpected argument %q", fs.Arg(0))
	}
	if *interval < 200*time.Millisecond {
		return errors.New("top: -interval must be at least 200ms")
	}
	path := *socket
	if path == "" {
		cfg, err := config.NewWithOptions(config.ConfigOptions{Subsystem: "CCB", LocalName: *localName})
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}
		if path = topSocketPath(cfg); path == "" {
			return errors.New("top: CCB_TOP_SOCKET turns the broker's socket off, or LOG is not set; -socket names one")
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	q := topQuery{ActivityQuery: ccbserver.ActivityQuery{By: ccbserver.ActivityGroup(*by), Sort: *sortBy, Limit: *rows, CCBID: *ccbid}}
	if *once || *asJSON || *ccbid != "" || !term.IsTerminal(int(os.Stdout.Fd())) {
		reply, err := askTop(ctx, path, q)
		if err != nil {
			return fmt.Errorf("top: %w", err)
		}
		return printTop(os.Stdout, reply, *asJSON)
	}
	// A bad -by or -sort is better said before the screen is taken over.
	if _, err := askTop(ctx, path, q); err != nil {
		return fmt.Errorf("top: %w", err)
	}
	return watchTop(ctx, path, q, *interval)
}

// topJSON is what -json prints: the report, with "upstreams" among its
// fields.
type topJSON struct {
	*ccbserver.ActivityReport
	Upstreams []topUpstream `json:"upstreams,omitempty"`
}

// printTop writes one report.
func printTop(w io.Writer, reply *topReply, asJSON bool) error {
	rep := reply.Report
	if asJSON {
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(topJSON{rep, reply.Upstreams})
	}
	var lines []string
	if rep.Registration != nil {
		lines = registrationLines(rep.Registration, rep.Time)
	} else {
		lines = append(summaryLines(rep, reply.Upstreams), tableLines(rep)...)
	}
	_, err := io.WriteString(w, strings.Join(lines, "\n")+"\n")
	return err
}

// watchTop refreshes the screen until the user quits or ctx ends.
func watchTop(ctx context.Context, path string, q topQuery, interval time.Duration) error {
	keys := make(chan byte)
	if in := int(os.Stdin.Fd()); term.IsTerminal(in) {
		old, err := term.MakeRaw(in)
		if err != nil {
			return fmt.Errorf("top: %w", err)
		}
		defer func() { _ = term.Restore(in, old) }()
		go readKeys(ctx, os.Stdin, keys)
	}
	// The alternate screen, so that the shell's is as it was afterwards.
	fmt.Print("\x1b[?1049h\x1b[?25l")
	defer fmt.Print("\x1b[?25h\x1b[?1049l")

	limit := q.Limit
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		width, height, err := term.GetSize(int(os.Stdout.Fd()))
		if err != nil || width <= 0 || height <= 0 {
			width, height = 80, 24
		}
		q.Limit = max(height-topHeaderLines, 1)
		if limit > 0 {
			q.Limit = min(q.Limit, limit)
		}
		var lines []string
		reply, err := askTop(ctx, path, q)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			// The broker may be restarting: keep asking.
			lines = []string{"htc-ccb top: " + clean(err.Error()), "", "trying again; q quits"}
		} else {
			lines = append(summaryLines(reply.Report, reply.Upstreams), tableLines(reply.Report)...)
		}
		fmt.Print(screen(lines, width, height))

		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		case k := <-keys:
			if quit := topKey(k, &q.ActivityQuery); quit {
				return nil
			}
		}
	}
}

func readKeys(ctx context.Context, r io.Reader, keys chan<- byte) {
	b := make([]byte, 1)
	for {
		n, err := r.Read(b)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		select {
		case keys <- b[0]:
		case <-ctx.Done():
			return
		}
	}
}

// topKey changes q as k asks, and reports whether it asks to quit.
func topKey(k byte, q *ccbserver.ActivityQuery) (quit bool) {
	switch k {
	case 'q', 'Q', 3, 4: // the terminal is raw: ^C and ^D arrive as bytes
		return true
	case 'b':
		q.By = step(ccbserver.ActivityGroups, q.By, 1)
	case 's':
		q.Sort = step(ccbserver.ActivitySorts, q.Sort, 1)
	case 'r':
		q.Sort = step(ccbserver.ActivitySorts, q.Sort, -1)
	}
	return false
}

func step[T comparable](all []T, cur T, by int) T {
	return all[(slices.Index(all, cur)+by+len(all))%len(all)]
}

// screen is lines as one full redraw: each cut to the width, the rest of it
// and of the screen cleared.
func screen(lines []string, width, height int) string {
	var b strings.Builder
	b.WriteString("\x1b[H")
	for i, l := range lines {
		if i == height {
			break
		}
		if i > 0 {
			b.WriteString("\r\n")
		}
		b.WriteString(cut(l, width))
		b.WriteString("\x1b[K")
	}
	b.WriteString("\x1b[J")
	return b.String()
}

// topHeaderLines is how many lines summaryLines and tableLines put around the
// rows, at most.
const topHeaderLines = 8

func summaryLines(rep *ccbserver.ActivityReport, ups []topUpstream) []string {
	t := rep.Total
	locked := fmt.Sprintf("%d locked out", t.LockedOut)
	switch rep.LockoutMode {
	case string(ccbserver.BanOff):
		locked = "lockouts off"
	case string(ccbserver.BanObserve):
		locked = fmt.Sprintf("%d would be locked out (observe mode)", t.WouldLockOut)
	}
	lines := []string{
		fmt.Sprintf("htc-ccb %s  up %s  %s  %s", clean(rep.PublicAddress),
			span(time.Duration(rep.UptimeSeconds)*time.Second), size(float64(rep.MemoryBytes)), rep.Time.UTC().Format("15:04:05 UTC")),
		fmt.Sprintf("%d daemons  %d relays  up %s/s  down %s/s", t.Daemons, t.Relays, size(t.Up), size(t.Down)),
		fmt.Sprintf("last minute: %d registrations  %d drops  %d requests (%.1f/s)  %d refusals  |  %s",
			t.Registrations, t.Drops, t.Requests, float64(t.Requests)/60, t.Refusals, locked),
	}
	if len(ups) > 0 {
		lines = append(lines, upstreamLine(ups, rep.Time))
	}
	if rep.Note != "" {
		lines = append(lines, "note: "+clean(rep.Note))
	}
	return append(lines, "")
}

// upstreamLine is each upstream registration's state, on one line.
func upstreamLine(ups []topUpstream, now time.Time) string {
	parts := make([]string, len(ups))
	for i, u := range ups {
		p := clean(u.NextHop) + " " + strings.ToLower(clean(u.State))
		if !u.ConnectedSince.IsZero() {
			p += " " + span(now.Sub(u.ConnectedSince))
		}
		if u.Reconnects > 0 {
			p += fmt.Sprintf(" (%d reconnects)", u.Reconnects)
		}
		parts[i] = p
	}
	return "upstream: " + strings.Join(parts, "  |  ")
}

// tableLines is the rows under their headings, the sorted column's marked.
func tableLines(rep *ccbserver.ActivityReport) []string {
	grouped := rep.By != ccbserver.ByAddress
	type column struct {
		head, sort string
		cell       func(*ccbserver.ActivityRow) string
	}
	num := func(f func(*ccbserver.ActivityRow) int64) func(*ccbserver.ActivityRow) string {
		return func(r *ccbserver.ActivityRow) string { return fmt.Sprint(f(r)) }
	}
	cols := []column{
		{string(rep.By), "name", func(r *ccbserver.ActivityRow) string { return cut(clean(r.Name), 44) }},
	}
	if grouped {
		cols = append(cols, column{"addrs", "", num(func(r *ccbserver.ActivityRow) int64 { return int64(r.Addresses) })})
	}
	cols = append(cols,
		column{"daemons", "daemons", num(func(r *ccbserver.ActivityRow) int64 { return int64(r.Daemons) })},
		column{"relays", "relays", num(func(r *ccbserver.ActivityRow) int64 { return int64(r.Relays) })},
		column{"up/s", "up", func(r *ccbserver.ActivityRow) string { return size(r.Up) }},
		column{"down/s", "down", func(r *ccbserver.ActivityRow) string { return size(r.Down) }},
		column{"reg/m", "registrations", num(func(r *ccbserver.ActivityRow) int64 { return r.Registrations })},
		column{"drop/m", "drops", num(func(r *ccbserver.ActivityRow) int64 { return r.Drops })},
		column{"req/m", "requests", num(func(r *ccbserver.ActivityRow) int64 { return r.Requests })},
		column{"refused/m", "refusals", num(func(r *ccbserver.ActivityRow) int64 { return r.Refusals })},
		column{"locked", "locked", func(r *ccbserver.ActivityRow) string { return lockedCell(r, rep.Time, grouped) }},
		column{"why", "", why},
	)
	table := [][]string{make([]string, len(cols))}
	for i, c := range cols {
		table[0][i] = strings.ToUpper(c.head)
		if c.sort == rep.Sort {
			table[0][i] += "*"
		}
	}
	for i := range rep.Rows {
		line := make([]string, len(cols))
		for j, c := range cols {
			line[j] = c.cell(&rep.Rows[i])
		}
		table = append(table, line)
	}
	widths := make([]int, len(cols))
	for _, line := range table {
		for i, cell := range line {
			widths[i] = max(widths[i], utf8.RuneCountInString(cell))
		}
	}
	out := make([]string, 0, len(table)+1)
	for _, line := range table {
		var b strings.Builder
		for i, cell := range line {
			pad := strings.Repeat(" ", widths[i]-utf8.RuneCountInString(cell))
			switch i {
			case 0:
				b.WriteString(cell + pad)
			case len(line) - 1:
				b.WriteString("  " + cell)
			default:
				b.WriteString("  " + pad + cell)
			}
		}
		out = append(out, strings.TrimRight(b.String(), " "))
	}
	if more := rep.RowCount - len(rep.Rows); more > 0 {
		out = append(out, fmt.Sprintf("... and %d more", more))
	}
	return out
}

// lockedCell is how long an address is still locked out, or how many of a
// group are. A lockout of observe mode, which refuses nothing, is in
// parentheses.
func lockedCell(r *ccbserver.ActivityRow, now time.Time, grouped bool) string {
	switch {
	case r.LockedOut > 0 && (grouped || r.LockedOutUntil == nil):
		return fmt.Sprint(r.LockedOut)
	case r.LockedOut > 0:
		return span(r.LockedOutUntil.Sub(now))
	case r.WouldLockOut > 0:
		return fmt.Sprintf("(%d)", r.WouldLockOut)
	}
	return "-"
}

// why is a row's most common drop and refusal reasons.
func why(r *ccbserver.ActivityRow) string {
	var parts []string
	if r.DropReason != "" {
		parts = append(parts, "drops: "+clean(r.DropReason))
	}
	if r.RefusalReason != "" {
		parts = append(parts, "refusals: "+clean(r.RefusalReason))
	}
	return strings.Join(parts, "; ")
}

func registrationLines(r *ccbserver.ActivityRegistration, now time.Time) []string {
	ago := func(t *time.Time) string {
		if t == nil {
			return "unknown"
		}
		return fmt.Sprintf("%s (%s ago)", t.UTC().Format(time.RFC3339), span(now.Sub(*t)))
	}
	if !r.Known {
		return []string{fmt.Sprintf("ccbid %d: not registered, and no record of it", r.CCBID)}
	}
	state := "not connected"
	if r.Connected {
		state = "connected"
	}
	lines := []string{
		fmt.Sprintf("ccbid %d: %s", r.CCBID, state),
		"  name        " + clean(r.Name),
	}
	if !r.Connected {
		return append(lines, "  was from    "+clean(r.Address), "  last record "+ago(r.Since))
	}
	from := clean(r.Address)
	if r.Carrier {
		from += " (over a carrier)"
	}
	return append(lines, "  from        "+from, "  since       "+ago(r.Since), "  last heard  "+ago(r.LastHeard),
		fmt.Sprintf("  requests    %d waiting for it", r.PendingRequests))
}

// clean makes text a peer chose safe to print: a daemon's name could
// otherwise carry terminal escape sequences.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

// cut shortens s to n characters.
func cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	if n < 2 {
		return string(r[:max(n, 0)])
	}
	return string(r[:n-1]) + "…"
}

// size is a byte count in a few characters.
func size(b float64) string {
	const units = "KMGTP"
	if b < 1024 {
		return fmt.Sprintf("%.0f B", b)
	}
	i := -1
	for b >= 1023.5 && i < len(units)-1 {
		b /= 1024
		i++
	}
	if b < 9.95 {
		return fmt.Sprintf("%.1f %ciB", b, units[i])
	}
	return fmt.Sprintf("%.0f %ciB", b, units[i])
}

// span is a duration in its two largest units.
func span(d time.Duration) string {
	d = max(d, 0)
	s := int64(d / time.Second)
	switch {
	case s >= 86400:
		return fmt.Sprintf("%dd%dh", s/86400, s%86400/3600)
	case s >= 3600:
		return fmt.Sprintf("%dh%dm", s/3600, s%3600/60)
	case s >= 60:
		return fmt.Sprintf("%dm%ds", s/60, s%60)
	}
	return fmt.Sprintf("%ds", s)
}
