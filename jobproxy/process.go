package jobproxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// The descriptors a child process finds its listener and socket pair on.
const (
	childListenerFD = 3
	childControlFD  = 4
)

// ChildOptions is how a child process runs.
type ChildOptions struct {
	// UID and GID are the ids the child takes; -1 keeps the process's own.
	UID, GID int
	// RequireConfinement refuses to serve without the seccomp allowlist on
	// Linux or Seatbelt on macOS.
	RequireConfinement bool
	// SkipLandlock leaves Landlock out on Linux, as on a kernel without it,
	// leaving the seccomp allowlist alone. It is for testing that case.
	SkipLandlock     bool
	IdleTimeout      time.Duration
	HandshakeTimeout time.Duration
	// MaxAuthenticatedPerSecret is ChildConfig's.
	MaxAuthenticatedPerSecret int
	Logger                    *slog.Logger
}

// RunChildProcess is the body of a child process started by ExecSpawner: it
// takes its listener and socket pair from descriptors 3 and 4, gives up root
// and its file access, and runs RunChild. Nothing is read from a client
// before the process is confined.
func RunChildProcess(ctx context.Context, opts ChildOptions) error {
	log := opts.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	lnFile := os.NewFile(childListenerFD, "job-proxy-listener")
	ctrlFile := os.NewFile(childControlFD, "job-proxy-control")
	if lnFile == nil || ctrlFile == nil {
		return fmt.Errorf("jobproxy: descriptors %d and %d are not open", childListenerFD, childControlFD)
	}
	ln, err := net.FileListener(lnFile)
	_ = lnFile.Close()
	if err != nil {
		return fmt.Errorf("jobproxy: the listener: %w", err)
	}
	c, err := net.FileConn(ctrlFile)
	_ = ctrlFile.Close()
	if err != nil {
		return fmt.Errorf("jobproxy: the socket pair: %w", err)
	}
	ctrl, ok := c.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("jobproxy: the socket pair is a %T", c)
	}
	if opts.UID >= 0 && opts.GID >= 0 {
		if err := DropIdentity(opts.UID, opts.GID); err != nil {
			return fmt.Errorf("jobproxy: giving up the broker's identity: %w", err)
		}
	} else if err := dropGroups(); err != nil {
		// Run without root, the child keeps the broker's groups; the seccomp
		// allowlist or Seatbelt still refuses it every file.
		log.Warn("job proxy child runs with the broker's supplementary groups", "error", err)
	}
	// The listener and connection above start the runtime's poller, which
	// the seccomp allowlist would refuse to create afterwards.
	how, err := confine(opts.SkipLandlock)
	switch {
	case err == nil:
		log.Info("job proxy child confined", "by", how)
	case opts.RequireConfinement:
		return fmt.Errorf("jobproxy: confining the child: %w", err)
	default:
		log.Warn("job proxy child runs without the seccomp allowlist or Seatbelt", "error", err, "by", how)
	}
	return RunChild(ctx, ChildConfig{Listener: ln, Control: ctrl, IdleTimeout: opts.IdleTimeout,
		HandshakeTimeout: opts.HandshakeTimeout, MaxAuthenticatedPerSecret: opts.MaxAuthenticatedPerSecret, Logger: log})
}

// ExecSpawner starts children by running path with args, with no environment
// but env, and the listener and socket pair on descriptors 3 and 4. Each line
// the child writes to its standard error is logged to log.
func ExecSpawner(path string, args, env []string, log *slog.Logger) SpawnFunc {
	return func(listener, control *os.File) (Child, error) {
		cmd := exec.Command(path, args...) //nolint:gosec // this binary, with arguments the broker built
		cmd.Env = env
		if cmd.Env == nil {
			cmd.Env = []string{}
		}
		cmd.Dir = "/"
		cmd.ExtraFiles = []*os.File{listener, control}
		stderr, err := cmd.StderrPipe()
		if err != nil {
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		p := &execChild{cmd: cmd, logged: make(chan struct{})}
		go p.log(stderr, log)
		return p, nil
	}
}

type execChild struct {
	cmd    *exec.Cmd
	logged chan struct{}
	once   sync.Once
}

// The child's standard error is logged a line at a time, each cut to
// maxChildLogLine bytes, at most childLogRate lines a second beyond a burst of
// childLogBurst. What anyone can make the child write must not fill the
// broker's log.
const (
	maxChildLogLine = 512
	childLogRate    = 5
	childLogBurst   = 50
)

func (p *execChild) log(r io.Reader, log *slog.Logger) {
	defer close(p.logged)
	lim := rate.NewLimiter(childLogRate, childLogBurst)
	dropped := 0
	br := bufio.NewReaderSize(r, maxChildLogLine)
	for {
		line, isPrefix, err := br.ReadLine()
		if err != nil {
			break
		}
		text := string(line)
		for isPrefix && err == nil { // the rest of a long line is not logged
			_, isPrefix, err = br.ReadLine()
		}
		if log == nil {
			continue
		}
		if !lim.Allow() {
			dropped++
			continue
		}
		if dropped > 0 {
			log.Warn("job proxy child: lines not logged", "lines", dropped)
			dropped = 0
		}
		log.Info("job proxy child", "line", text)
	}
	_, _ = io.Copy(io.Discard, r)
}

func (p *execChild) Wait() error {
	<-p.logged
	return p.cmd.Wait()
}

func (p *execChild) Kill() {
	p.once.Do(func() {
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
	})
}
