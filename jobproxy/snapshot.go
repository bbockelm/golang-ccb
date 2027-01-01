package jobproxy

import "sync"

// snapshots shares one call of take among the lookups that ask for it
// while it is waiting to start, so concurrent lookups cost one dump of the
// socket table, not one each. A lookup is given only a snapshot begun after
// it asked: one that joins while a dump runs waits for that one to finish
// and shares the next. So at most one dump runs and one waits, and at most
// maxLookups lookups use their snapshots at once.
type snapshots struct {
	take func() ([]byte, error)

	mu      sync.Mutex
	running *snapshot // being taken
	next    *snapshot // to be taken when running is done
	slots   chan struct{}

	joined func() // called once a lookup waits for next; for tests
}

type snapshot struct {
	done chan struct{}
	buf  []byte
	err  error
}

// maxLookups bounds the lookups that hold a snapshot at once; more wait.
const maxLookups = 64

func newSnapshots(take func() ([]byte, error)) *snapshots {
	return &snapshots{take: take, slots: make(chan struct{}, maxLookups)}
}

// use calls f with a snapshot taken after use was called.
func (s *snapshots) use(f func(buf []byte) (int, error)) (int, error) {
	s.slots <- struct{}{}
	defer func() { <-s.slots }()
	s.mu.Lock()
	c := s.next
	lead := c == nil
	if lead {
		c = &snapshot{done: make(chan struct{})}
		s.next = c
	}
	s.mu.Unlock()
	if s.joined != nil {
		s.joined()
	}
	if lead {
		s.run(c)
	}
	<-c.done
	if c.err != nil {
		return 0, c.err
	}
	return f(c.buf)
}

// run waits for the snapshot being taken, then takes c.
func (s *snapshots) run(c *snapshot) {
	s.mu.Lock()
	for s.running != nil {
		r := s.running
		s.mu.Unlock()
		<-r.done
		s.mu.Lock()
	}
	s.running = c
	s.next = nil // a lookup from here on may not share c: it starts now
	s.mu.Unlock()
	c.buf, c.err = s.take()
	s.mu.Lock()
	s.running = nil
	s.mu.Unlock()
	close(c.done)
}
