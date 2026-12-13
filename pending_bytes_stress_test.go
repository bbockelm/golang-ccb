package ccbserver

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/httpcarrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
)

// stressOpenPipe is openPipe without t.Fatal, for goroutines.
func stressOpenPipe(url string) (*carrier.MuxDialer, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var pipe net.Conn
	var err error
	if u, ok := parseCarrierRef(url); ok && u.scheme == "https" {
		pipe, err = httpcarrier.Dial(ctx, httpcarrier.DialConfig{URL: url, Unauthenticated: true, Proxy: wscarrier.NoProxy, Hold: time.Second})
	} else {
		pipe, err = wscarrier.Dial(ctx, wscarrier.DialConfig{URL: url, Unauthenticated: true, Proxy: wscarrier.NoProxy})
	}
	if err != nil {
		return nil, err
	}
	return carrier.NewMuxDialer(pipe)
}

func bytesSnapshot(lm *limiter) map[countKey]int64 {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	out := map[countKey]int64{}
	for k, v := range lm.bytes {
		out[k] = v
	}
	return out
}

// Many pipes over both carriers, concurrently: streams that
// send garbage, partial CEDAR frames, bulk data; some pipes authorized, some
// closed abruptly, some closed mid-write. Every byte counted must be returned.
func TestPendingBytesStress(t *testing.T) {
	l := Limits{LimitLoopback: true}
	l.Default.MaxPendingBytes = 1 << 30
	l.Default.MaxPendingBytesClass = 1 << 30
	l.Total.MaxPendingBytes = 1 << 30
	srv, wsURL := startAdmissionBroker(t, l, nil)
	lm := srv.limits
	urls := []string{wsURL, pollURL(wsURL)}
	var peak int64
	var peakMu sync.Mutex
	stopPeak := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopPeak:
				return
			case <-time.After(5 * time.Millisecond):
				h, _ := lm.pendingBytesTotal()
				peakMu.Lock()
				peak = max(peak, h)
				peakMu.Unlock()
			}
		}
	}()
	var wg sync.WaitGroup
	const pipes = 60
	for i := range pipes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := rand.New(rand.NewPCG(uint64(i), 7))
			md, err := stressOpenPipe(urls[i%2])
			if err != nil {
				t.Logf("pipe %d: %v", i, err)
				return
			}
			defer md.Close()
			var swg sync.WaitGroup
			for s := range 1 + r.IntN(4) {
				st, err := md.Open(context.Background())
				if err != nil {
					continue
				}
				mode := (i + s) % 5
				sleep := time.Duration(r.IntN(200)) * time.Millisecond
				swg.Add(1)
				go func() {
					defer swg.Done()
					defer st.Close()
					switch mode {
					case 0: // authorize
						cfg := *claimSec()
						cfg.Command = ccb.CommandProxyConnect
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
						defer cancel()
						_, _ = security.NewAuthenticator(&cfg, stream.NewStream(st)).ClientHandshake(ctx)
					case 1: // bulk data, never read by anything sensible
						_ = st.SetWriteDeadline(time.Now().Add(2 * time.Second))
						_, _ = st.Write(make([]byte, 100<<10))
					case 2: // partial CEDAR frame header then close
						_, _ = st.Write([]byte{0, 0, 0, 0x10})
					case 3: // garbage
						_, _ = fmt.Fprintf(st, "GET /%d HTTP/1.1\r\n\r\n", i)
					case 4: // data then FIN at once
						_, _ = st.Write(make([]byte, 4<<10))
					}
					time.Sleep(sleep)
				}()
			}
			swg.Wait()
			if r.IntN(3) == 0 {
				time.Sleep(time.Duration(r.IntN(300)) * time.Millisecond)
			}
		}()
	}
	wg.Wait()
	close(stopPeak)
	deadline := time.Now().Add(20 * time.Second)
	for {
		snap := bytesSnapshot(lm)
		if len(snap) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pending bytes still counted after every pipe closed: %v", snap)
		}
		time.Sleep(50 * time.Millisecond)
	}
	peakMu.Lock()
	t.Logf("peak pending bytes %d", peak)
	peakMu.Unlock()
}
