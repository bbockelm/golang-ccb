package jobproxy

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync"
)

// UnconfinedSpawner runs each child as a goroutine of this process, with
// cfg's timeouts. It gives no separation: it is for tests, and for programs
// that embed the proxy and accept that.
func UnconfinedSpawner(cfg ChildConfig) SpawnFunc {
	return func(listener, control *os.File) (Child, error) {
		ln, err := net.FileListener(listener)
		if err != nil {
			return nil, err
		}
		c, err := net.FileConn(control)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		ctrl, ok := c.(*net.UnixConn)
		if !ok {
			_ = ln.Close()
			_ = c.Close()
			return nil, fmt.Errorf("the socket pair is a %T", c)
		}
		cc := cfg
		cc.Listener, cc.Control = ln, ctrl
		ctx, cancel := context.WithCancel(context.Background())
		g := &goroutineChild{cancel: cancel, done: make(chan struct{})}
		go func() {
			defer close(g.done)
			g.err = RunChild(ctx, cc)
			_ = ctrl.Close()
		}()
		return g, nil
	}
}

type goroutineChild struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error
	once   sync.Once
}

func (g *goroutineChild) Wait() error { <-g.done; return g.err }
func (g *goroutineChild) Kill()       { g.once.Do(g.cancel) }
