package asn

// Sync and the politeness a restarted process keeps.

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/asn/asntest"
)

// TestSyncHonoursPersistedRetryAfter: CAIDA answered 429 with a
// Retry-After of two hours, which the state file records as NotBefore so
// that a restarted process does not ask again sooner. A program that
// restarts and calls Sync (as the docs suggest, "before Start", or to
// fetch once) should not send another request inside that window.
func TestSyncHonoursPersistedRetryAfter(t *testing.T) {
	f := newDLFixture(t)
	f.caida.Publish("v4", 1, "a.pfx2as.gz", gz(t, asntest.PrefixData("v4", 10, 64500)), t0)
	f.caida.Publish("v6", 1, "a6.pfx2as.gz", gz(t, asntest.PrefixData("v6", 10, 64500)), t0)
	f.caida.SetOverride(func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Retry-After", "7200")
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	})
	cfg := f.cfg()
	cfg.Orgs = false
	d1 := NewDownloader(cfg, Options{Logger: slog.New(f.lc), RandN: maxRand})
	if err := d1.Sync(context.Background(), SyncOptions{}); err == nil {
		t.Fatal("precondition: the 429 was not an error")
	}
	f.caida.Requests() // clear

	// The process restarts, and its startup calls Sync again.
	d2 := NewDownloader(cfg, Options{Logger: slog.New(f.lc), RandN: maxRand})
	if next := d2.Status().Jobs[JobPrefixes].Next; next.IsZero() {
		t.Fatal("precondition: no next attempt scheduled")
	}
	err := d2.Sync(context.Background(), SyncOptions{})
	var nd *NotDueError
	if !errors.Is(err, ErrNotDue) || !errors.As(err, &nd) || nd.Job != JobPrefixes || nd.Until.Before(time.Now().Add(time.Hour)) {
		t.Errorf("Sync inside the Retry-After window: %v; want not due for about two hours", err)
	}
	if reqs := f.caida.Requests(); len(reqs) != 0 {
		t.Errorf("Sync sent %d requests inside the server's Retry-After window (next attempt was %v): %+v",
			len(reqs), d2.Status().Jobs[JobPrefixes].Next, reqs)
	}
}

// TestOnInstallMayCallBack: OnInstall is the hook a second program
// reloads its tables from; a natural one looks at Status (or calls Recheck
// when the reload fails). When another process sharing the directory
// installed the files, OnInstall runs with the downloader's mutex held, and
// such a callback deadlocks.
func TestOnInstallMayCallBack(t *testing.T) {
	f := newDLFixture(t)
	var d *Downloader
	d = NewDownloader(f.cfg(), Options{Logger: slog.New(f.lc), RandN: maxRand,
		OnInstall: func() { _ = d.Status() }})
	// Meanwhile another process sharing the directory installs the files.
	installFresh(t, f)
	done := make(chan error, 1)
	go func() { done <- d.Sync(context.Background(), SyncOptions{}) }()
	select {
	case err := <-done:
		// Each job finds the files the other process installed just now.
		if !errors.Is(err, ErrCheckedElsewhere) {
			t.Fatalf("Sync: %v; want ErrCheckedElsewhere", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Sync deadlocked: OnInstall called Status with the downloader's mutex held")
	}
}

// TestSyncSparesAnotherProcessesDownload: while another process
// holds the directory's lock and is writing a download into a temporary
// file, Sync (a one-shot fetch, say) skips the check as busy, but first
// deletes that process's temporary file. (run does the same at Start; the
// race predates this change, Sync makes it reachable at any time.)
func TestSyncSparesAnotherProcessesDownload(t *testing.T) {
	f := newDLFixture(t)
	installFresh(t, f)
	lock, err := lockASNDir(f.dir) // the other process
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Close() }()
	tmp, err := os.CreateTemp(f.dir, asnTempPattern) // its download in flight
	if err != nil {
		t.Fatal(err)
	}
	_ = tmp.Close()
	d := NewDownloader(f.cfg(), Options{Logger: slog.New(f.lc), RandN: maxRand})
	// The files are fresh, so only a forced Sync tries the directory.
	if err := d.Sync(context.Background(), SyncOptions{}); !errors.Is(err, ErrNotDue) {
		t.Fatalf("Sync of fresh files: %v; want ErrNotDue", err)
	}
	if err := d.Sync(context.Background(), SyncOptions{Force: true}); !errors.Is(err, ErrDirBusy) {
		t.Fatalf("Sync: %v; want ErrDirBusy", err)
	}
	if _, err := os.Stat(tmp.Name()); err != nil {
		t.Errorf("the other process's download was removed: %v", err)
	}
}
