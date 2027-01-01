package jobproxy

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Lookups that ask while a dump runs do not get that dump: they share the
// next one, begun after they asked.
func TestSnapshotsShareOnlyLaterDumps(t *testing.T) {
	var dumps atomic.Int32
	started := make(chan int32, 4)
	gates := []chan struct{}{make(chan struct{}), make(chan struct{})}
	s := newSnapshots(func() ([]byte, error) {
		n := dumps.Add(1)
		started <- n
		<-gates[n-1]
		return []byte{byte(n)}, nil
	})
	joined := make(chan struct{}, 4)
	s.joined = func() { joined <- struct{}{} }
	read := func(buf []byte) (int, error) { return int(buf[0]), nil }
	wait := func(what string, ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s did not happen", what)
		}
	}
	dump := func() int32 {
		t.Helper()
		select {
		case n := <-started:
			return n
		case <-time.After(20 * time.Second):
			t.Fatal("no dump started")
			return 0
		}
	}
	got := make([]int, 3)
	var wg sync.WaitGroup
	wg.Go(func() { got[0], _ = s.use(read) })
	wait("the first lookup", joined)
	if n := dump(); n != 1 {
		t.Fatalf("dump %d started first", n)
	}
	// Dump 1 is running: these two ask after it began.
	for i := 1; i <= 2; i++ {
		wg.Go(func() { got[i], _ = s.use(read) })
		wait("a later lookup", joined)
	}
	close(gates[0])
	if n := dump(); n != 2 {
		close(gates[1])
		t.Fatalf("dump %d started second", n)
	}
	close(gates[1])
	wg.Wait()
	if got[0] != 1 || got[1] != 2 || got[2] != 2 {
		t.Errorf("lookups got dumps %v, want [1 2 2]", got)
	}
	if n := dumps.Load(); n != 2 {
		t.Errorf("%d dumps, want 2", n)
	}
}

// Many lookups at once cost few dumps, and each still gets an answer.
func TestSnapshotsUnderLoad(t *testing.T) {
	var dumps atomic.Int32
	s := newSnapshots(func() ([]byte, error) {
		dumps.Add(1)
		time.Sleep(time.Millisecond) // a dump takes a while
		return []byte{1}, nil
	})
	var wg sync.WaitGroup
	var bad atomic.Int32
	for range 500 {
		wg.Go(func() {
			if n, err := s.use(func(b []byte) (int, error) { return int(b[0]), nil }); n != 1 || err != nil {
				bad.Add(1)
			}
		})
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Errorf("%d lookups failed", bad.Load())
	}
	if n := dumps.Load(); n >= 500 {
		t.Errorf("%d dumps for 500 lookups", n)
	}
	t.Logf("%d dumps for 500 lookups", dumps.Load())
}
