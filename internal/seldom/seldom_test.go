package seldom

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestWarn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		log := slog.New(slog.NewTextHandler(&out, nil))
		var l Log
		for range 100 {
			l.Warn(log, "refused")
		}
		if n := strings.Count(out.String(), "refused"); n != 1 {
			t.Errorf("%d lines at once, want 1", n)
		}
		time.Sleep(every)
		out.Reset()
		l.Warn(log, "refused", "uid", 7)
		if got := out.String(); !strings.Contains(got, "uid=7 others_not_logged=99") {
			t.Errorf("a minute later: %s", got)
		}
		time.Sleep(every)
		out.Reset()
		if l.Warn(log, "refused"); strings.Contains(out.String(), "others") {
			t.Errorf("with none left out: %s", out.String())
		}
	})
}
