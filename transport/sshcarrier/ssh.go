package sshcarrier

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

const (
	// DefaultPort is the SSH port when the address names none.
	DefaultPort = "22"
	// DefaultTimeout bounds the TCP connect and the SSH handshake.
	DefaultTimeout = 30 * time.Second
	// DefaultStderrLines is how many of the remote command's last stderr lines
	// are kept to explain a carrier that died.
	DefaultStderrLines = 20
	// settleGrace bounds the wait at end-of-stream for the remote command's
	// exit status.
	settleGrace = time.Second
	// closeGrace bounds how long closing a session waits for its close message
	// to be written. Writing it to a working link only copies a few bytes to
	// the socket buffer; a link that has not taken them in this long is
	// stalled.
	closeGrace = time.Second
)

// Config describes the SSH session that carries the tunnel.
type Config struct {
	// Addr is the server, "host" or "host:port" (DefaultPort if absent).
	Addr string
	// User is the login name. Empty uses the current user.
	User string

	// KnownHosts are the files to verify the server's host key against, in the
	// format ssh(1) uses. One of KnownHosts, HostKeys or HostKeyCallback is
	// REQUIRED: there is no mode that accepts any key.
	KnownHosts []string

	// HostKeys are known_hosts lines supplied directly, for a broker with no
	// durable filesystem to keep a file on -- a container, a glidein. They are
	// combined with KnownHosts.
	//
	// This is config, not state the broker discovers: there is no
	// trust-on-first-use anywhere in this package. A carrier hands the whole
	// tunnel to whatever answers the address, so the first connection is
	// exactly the one that must already know what it is talking to.
	HostKeys []string
	// HostKeyCallback overrides KnownHosts. Tests use it with a pinned key;
	// production should not need it.
	HostKeyCallback ssh.HostKeyCallback

	// IdentityFiles are private keys to offer, in order.
	IdentityFiles []string
	// Agent consults SSH_AUTH_SOCK when set.
	Agent bool

	// Prompter answers a server that asks for a password or a
	// keyboard-interactive challenge. Nil means this carrier cannot satisfy
	// such a server at all, and it will not offer those methods.
	Prompter Prompter

	// ProxyJump is a chain of hosts to reach Addr through, nearest first, in
	// ssh(1)'s -J form: [user@]host[:port].
	//
	// Every hop is verified against the same host-key policy as the
	// destination. A chain is only as trustworthy as its weakest link, and a
	// jump host nobody has approved can see and alter everything that crosses
	// it -- so there is no "the bastion is internal, skip it" mode.
	ProxyJump []string

	// Command runs on the far host; its stdin and stdout become the carrier
	// pipe. Empty requests the default shell, which is almost never what a
	// carrier wants.
	Command string

	// HelperListen is the address the staged splice helper accepts local
	// connections on -- what daemons on the far host name as their CCB. Empty
	// leaves the helper's own default.
	HelperListen string

	// Timeout bounds the connect and handshake. Zero uses DefaultTimeout.
	Timeout time.Duration

	// Logger receives the remote command's stderr as it arrives, at debug
	// level, and the last lines are attached to an error when the pipe dies.
	Logger *slog.Logger

	// StderrLines overrides DefaultStderrLines.
	StderrLines int

	// authOverride supplies credentials directly, bypassing the agent and
	// identity files. Unexported: it exists so tests need neither a key on
	// disk nor an agent, and production has no way to reach it.
	authOverride []ssh.AuthMethod
}

// Diagnostics is implemented by the net.Conn Dial returns, so a staged carrier
// check can report why a session ended rather than a bare EOF.
type Diagnostics interface {
	// Stderr returns the remote command's most recent stderr lines.
	Stderr() string
	// Exited reports the command's exit error and whether it has exited.
	Exited() (error, bool)
}

// HostKeyError reports a server whose key is not in known_hosts, or does not
// match the entry there.
//
// It is called out as its own type because it is the archetype of a failure no
// amount of retrying fixes: a person has to look at the key and decide. The
// carrier's retry policy uses this to stop hammering a host nobody has
// approved. A changed key is the more serious case and says so.
type HostKeyError struct {
	Addr    string
	Err     error
	Changed bool

	// Offered is the key the server actually presented, captured during the
	// failed handshake. Having it means the operator does not need a second
	// round trip to find out what to approve -- and, more to the point, does
	// not need to re-fetch it from the same unverified source.
	Offered ssh.PublicKey
	// Where names the file to add the line to, for the message.
	Where string
}

func (e *HostKeyError) Error() string {
	what := "is not in known_hosts"
	if e.Changed {
		what = "does not match known_hosts"
	}
	msg := fmt.Sprintf("sshcarrier: the host key for %s %s: %v", e.Addr, what, e.Err)
	if help := e.Help(); help != "" {
		msg += "\n" + help
	}
	return msg
}

// Help gives an operator what they need to make the decision: the fingerprint
// that was offered, somewhere to put it, and the line to put there.
//
// Verifying a fingerprint against a trusted source is the step that cannot be
// automated, so the message asks for it once and plainly. The note about
// ssh-keyscan is there because it is the first tool most people reach for and
// it is worth knowing exactly what it establishes -- not as a reproach for
// reaching for it.
func (e *HostKeyError) Help() string {
	if e.Offered == nil {
		return ""
	}
	line := knownhosts.Line([]string{knownhosts.Normalize(e.Addr)}, e.Offered)
	where := e.Where
	if where == "" {
		// No file is configured, so the inline setting is the only place the
		// line can go; pointing at a file they do not have would not help.
		return fmt.Sprintf(
			"The server offered %s %s.\n"+
				"%sVerify that fingerprint against a source you trust, then set this line as\n"+
				"CCB_CARRIER_SSH_HOST_KEY:\n\n  %s\n%s",
			e.Offered.Type(), ssh.FingerprintSHA256(e.Offered), e.preamble(), line, e.keyscanNote())
	}
	return fmt.Sprintf(
		"The server offered %s %s.\n"+
			"%sVerify that fingerprint against a source you trust, then add this line to %s\n"+
			"(or set it as CCB_CARRIER_SSH_HOST_KEY):\n\n  %s\n%s",
		e.Offered.Type(), ssh.FingerprintSHA256(e.Offered), e.preamble(), where, line, e.keyscanNote())
}

// preamble says what kind of situation this is, for the case where it is not
// simply a host nobody has approved yet.
func (e *HostKeyError) preamble() string {
	if !e.Changed {
		return ""
	}
	// A rotation and an interposed host are indistinguishable from here, so
	// say that and leave the call to the person who can find out.
	return "This differs from the key already on record. A rotated key and an interposed\n" +
		"host look the same from here, so confirming the change with the site first is\n" +
		"worth the trouble.\n"
}

// keyscanNote gives the command that produces the same line, and says what it
// establishes. An operator who wants to generate the line themselves -- on
// another machine, or to compare -- should not have to work out the flags.
func (e *HostKeyError) keyscanNote() string {
	host, port, err := net.SplitHostPort(e.Addr)
	if err != nil {
		host, port = e.Addr, DefaultPort
	}
	cmd := "ssh-keyscan -t " + e.Offered.Type()
	if port != DefaultPort {
		cmd += " -p " + port
	}
	cmd += " " + host
	return fmt.Sprintf(
		"\nTo produce the same line yourself:\n\n  %s\n\n"+
			"It reads the key from the host, so it shows what is answering that address\n"+
			"rather than confirming which host that is.\n", cmd)
}

func (e *HostKeyError) Unwrap() error { return e.Err }

// NeedsHuman reports that this failure will not clear on its own.
func (e *HostKeyError) NeedsHuman() bool { return true }

// Dial opens the SSH session and returns its stdin/stdout as a carrier pipe.
//
// ctx bounds establishing the session, not its life: the returned pipe outlives
// ctx and is torn down by Close, matching the carrier contract.
func Dial(ctx context.Context, cfg Config) (net.Conn, error) {
	client, err := Connect(ctx, cfg)
	if err != nil {
		return nil, err
	}
	conn, err := Start(client, cfg)
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	return conn, nil
}

// DialStaged is Dial with a zero-touch install in between: it connects, asks
// the far host what it is, puts the binary there if it is not already, and runs
// the staged copy.
//
// The command is derived from where the binary landed, so an operator
// configures a host and a binary rather than a path they would otherwise have
// to keep in step with the install. An explicit cfg.Command still wins, for a
// site that puts the binary somewhere itself.
//
// Closing the returned pipe closes the SSH connection with it; the staged file
// stays, which is the point -- the next broker to arrive finds it already
// there.
func DialStaged(ctx context.Context, cfg Config, stage StageConfig) (net.Conn, error) {
	client, err := Connect(ctx, cfg)
	if err != nil {
		return nil, err
	}
	conn, err := startStaged(ctx, client, cfg, stage)
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	return conn, nil
}

func startStaged(ctx context.Context, client *ssh.Client, cfg Config, stage StageConfig) (net.Conn, error) {
	if stage.Platform == (Platform{}) {
		p, err := DetectPlatform(ctx, client)
		if err != nil {
			return nil, err
		}
		stage.Platform = p
	}
	if stage.Logger == nil {
		stage.Logger = cfg.Logger
	}
	staged, err := Stage(ctx, client, stage)
	if err != nil {
		return nil, err
	}
	if cfg.Command == "" {
		cfg.Command = remoteCommand(staged, cfg.HelperListen)
	}
	return Start(client, cfg)
}

// ListenFlag names the address the staged splice helper accepts local
// connections on. Its carrier is the pipe it was started with, which it takes
// from stdin without being asked.
const ListenFlag = "-listen"

// SpliceFlag tells a full htc-ccb to be a splice helper. A dedicated
// htc-ccb-splice build is one already and takes no such flag.
const SpliceFlag = "-carrier-splice"

// remoteCommand builds what runs on the far host.
//
// There is no environment to control and no configuration to point at. The
// staged process is a splice helper: it accepts connections and copies bytes,
// reads no HTCondor configuration, and holds no credentials. The `env -i`
// wrapper that used to run here existed because the staged process was a
// broker and HTCondor lets a stray _CONDOR_<PARAM> in the environment override
// a configuration file -- a reconfiguration risk a byte relay does not have.
func remoteCommand(s StagedPaths, listen string) string {
	cmd := shellQuote(s.Binary)
	if !s.Helper {
		// A full htc-ccb was staged -- no helper build was available for this
		// platform, or the broker sent the binary it is running. Same relay,
		// larger file, and it has to be told which role to take.
		cmd += " " + SpliceFlag
	}
	if listen != "" {
		cmd += " " + ListenFlag + " " + shellQuote(listen)
	}
	return cmd
}

// Connect performs the TCP connect, the host-key check and authentication,
// and returns the live client.
//
// It is separate from Start because a zero-touch install has to happen in
// between: the binary is put there over this same connection, before anything
// is run.
func Connect(ctx context.Context, cfg Config) (*ssh.Client, error) {
	addr, err := normalizeAddr(cfg.Addr)
	if err != nil {
		return nil, err
	}
	hostKey, err := cfg.hostKeyCallback()
	if err != nil {
		return nil, err
	}
	st := &authState{}
	auths, err := cfg.authMethods()
	if err != nil {
		return nil, err
	}
	if cfg.Prompter != nil {
		// Offered after the key methods: a host that takes a key should never
		// wake an operator.
		auths = append(auths, interactiveAuth(ctx, cfg, st), passwordAuth(ctx, cfg, st))
	}
	user := cfg.User
	if user == "" {
		if u := os.Getenv("USER"); u != "" {
			user = u
		} else {
			return nil, fmt.Errorf("sshcarrier: no user configured for %s and USER is unset", addr)
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	clientCfg := func(asUser string) *ssh.ClientConfig {
		return &ssh.ClientConfig{
			User:    asUser,
			Auth:    auths,
			Timeout: timeout,
		}
	}

	if len(cfg.ProxyJump) > 0 {
		client, err := dialThroughJumps(ctx, cfg, addr, user, hostKey, clientCfg)
		if err != nil {
			return nil, st.classify(err)
		}
		return client, nil
	}

	var offered ssh.PublicKey
	cc := clientCfg(user)
	cc.HostKeyCallback = capturingHostKey(hostKey, &offered)
	client, err := dialClient(ctx, addr, cc, &offered, firstOf(cfg.KnownHosts))
	if err != nil {
		return nil, st.classify(err)
	}
	return client, nil
}

// Start opens the session, wires stderr to the log, and runs cfg.Command. It
// takes ownership of client: closing the returned pipe closes the connection.
func Start(client *ssh.Client, cfg Config) (net.Conn, error) {
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	addr, err := normalizeAddr(cfg.Addr)
	if err != nil {
		return nil, err
	}
	if cfg.Command == "" {
		return nil, fmt.Errorf("sshcarrier: no remote command configured for %s", addr)
	}
	conn, err := startSession(client, cfg, addr, log)
	if err != nil {
		return nil, err
	}
	log.Debug("ssh carrier session started", "addr", addr, "command", cfg.Command)
	return conn, nil
}

// dialThroughJumps reaches addr through a chain of jump hosts, nearest first,
// as ssh -J does.
//
// Each hop is a full SSH connection with the same host-key policy and the same
// credentials, and the next hop is dialed *through* the previous one -- so the
// jump hosts never see the traffic in clear, only an encrypted channel they
// forward.
func dialThroughJumps(
	ctx context.Context,
	cfg Config,
	addr, user string,
	hostKey ssh.HostKeyCallback,
	clientCfg func(string) *ssh.ClientConfig,
) (*ssh.Client, error) {
	where := firstOf(cfg.KnownHosts)

	// The first hop is dialed directly.
	first, firstUser, err := parseJump(cfg.ProxyJump[0], user)
	if err != nil {
		return nil, err
	}
	var offered ssh.PublicKey
	cc := clientCfg(firstUser)
	cc.HostKeyCallback = capturingHostKey(hostKey, &offered)
	client, err := dialClient(ctx, first, cc, &offered, where)
	if err != nil {
		return nil, fmt.Errorf("sshcarrier: reaching jump host %s: %w", first, err)
	}

	// Each remaining hop, and finally the destination, is reached through the
	// connection already established.
	hops := make([]string, 0, len(cfg.ProxyJump))
	users := make([]string, 0, len(cfg.ProxyJump))
	for _, spec := range cfg.ProxyJump[1:] {
		h, u, err := parseJump(spec, user)
		if err != nil {
			_ = client.Close()
			return nil, err
		}
		hops = append(hops, h)
		users = append(users, u)
	}
	hops = append(hops, addr)
	users = append(users, user)

	for i, hop := range hops {
		next, err := dialVia(ctx, client, hop, users[i], hostKey, clientCfg, where)
		if err != nil {
			_ = client.Close()
			if i == len(hops)-1 {
				return nil, err
			}
			return nil, fmt.Errorf("sshcarrier: reaching jump host %s: %w", hop, err)
		}
		// The previous client stays alive underneath, carrying this one, and
		// closes with it (see hopConn). So closing the last client closes
		// every one before it.
		client = next
	}
	return client, nil
}

// hopConn is a connection forwarded through a jump host. It owns the client it
// runs over, so that whatever closes the next client -- its holder, a failed
// handshake, or its own connection ending -- closes the jump host's too.
type hopConn struct {
	net.Conn
	through *ssh.Client
	once    sync.Once
	err     error
}

// Close closes the jump host's connection, and the forwarded channel with it.
// It does not close the channel first: that is a write, which a stalled link
// would block.
func (c *hopConn) Close() error {
	c.once.Do(func() { c.err = c.through.Close() })
	return c.err
}

// dialVia opens a connection to hop over an existing client's forwarded
// channel. The new client owns through, and closes it when it closes; on an
// error the caller still has to.
func dialVia(
	ctx context.Context,
	through *ssh.Client,
	hop, user string,
	hostKey ssh.HostKeyCallback,
	clientCfg func(string) *ssh.ClientConfig,
	where string,
) (*ssh.Client, error) {
	fwd, err := through.DialContext(ctx, "tcp", hop)
	if err != nil {
		return nil, fmt.Errorf("sshcarrier: forwarding to %s: %w", hop, err)
	}
	raw := &hopConn{Conn: fwd, through: through}
	var offered ssh.PublicKey
	cc := clientCfg(user)
	cc.HostKeyCallback = capturingHostKey(hostKey, &offered)
	c, chans, reqs, err := ssh.NewClientConn(raw, hop, cc)
	if err != nil {
		_ = raw.Close()
		if ke := asKeyError(err); ke != nil {
			hke := &HostKeyError{Addr: hop, Err: err, Changed: len(ke.Want) > 0, Where: where}
			if offered != nil {
				hke.Offered = offered
			}
			return nil, hke
		}
		return nil, fmt.Errorf("sshcarrier: ssh handshake with %s: %w", hop, err)
	}
	return ssh.NewClient(c, chans, reqs), nil
}

// parseJump reads an ssh -J element: [user@]host[:port].
func parseJump(spec, defaultUser string) (addr, user string, err error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", "", fmt.Errorf("sshcarrier: empty jump host in ProxyJump")
	}
	user = defaultUser
	if at := strings.LastIndex(spec, "@"); at >= 0 {
		user, spec = spec[:at], spec[at+1:]
	}
	addr, err = normalizeAddr(spec)
	if err != nil {
		return "", "", err
	}
	return addr, user, nil
}

// dialClient makes the TCP connection under ctx and then runs the SSH
// handshake, classifying a host-key refusal so the retry policy can see it.
func dialClient(ctx context.Context, addr string, cc *ssh.ClientConfig, offered *ssh.PublicKey, where string) (*ssh.Client, error) {
	d := net.Dialer{Timeout: cc.Timeout}
	tcp, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("sshcarrier: dialing %s: %w", addr, err)
	}
	c, chans, reqs, err := ssh.NewClientConn(tcp, addr, cc)
	if err != nil {
		_ = tcp.Close()
		if ke := asKeyError(err); ke != nil {
			hke := &HostKeyError{
				Addr:    addr,
				Err:     err,
				Changed: len(ke.Want) > 0,
				Where:   where,
			}
			if offered != nil {
				hke.Offered = *offered
			}
			return nil, hke
		}
		return nil, fmt.Errorf("sshcarrier: ssh handshake with %s: %w", addr, err)
	}
	return ssh.NewClient(c, chans, reqs), nil
}

// asKeyError digs a knownhosts.KeyError out of whatever the handshake wrapped
// it in.
func asKeyError(err error) *knownhosts.KeyError {
	var ke *knownhosts.KeyError
	if errorsAs(err, &ke) {
		return ke
	}
	return nil
}

// startSession opens the channel, wires stderr to the log, and starts the
// remote command.
func startSession(client *ssh.Client, cfg Config, addr string, log *slog.Logger) (net.Conn, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("sshcarrier: opening a session on %s: %w", addr, err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("sshcarrier: session stdin: %w", err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("sshcarrier: session stdout: %w", err)
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("sshcarrier: session stderr: %w", err)
	}

	r := &remote{
		label:      addr + " " + cfg.Command,
		tail:       newTail(orInt(cfg.StderrLines, DefaultStderrLines)),
		log:        log,
		done:       make(chan struct{}),
		stderrDone: make(chan struct{}),
	}
	go r.drainStderr(stderr)

	if err := sess.Start(cfg.Command); err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("sshcarrier: starting %q on %s: %w", cfg.Command, addr, err)
	}
	go r.wait(sess)

	return &sshConn{
		sessionConn: sessionConn{
			r:        stdout,
			w:        stdin,
			sess:     sess,
			client:   client,
			addr:     sshAddr{label: addr},
			annotate: r.annotate,
			settle:   r.settle,
		},
		remote: r,
	}, nil
}

// sshConn is a session pipe that can say why it died.
type sshConn struct {
	sessionConn
	remote *remote
}

func (c *sshConn) Stderr() string        { return c.remote.tail.String() }
func (c *sshConn) Exited() (error, bool) { return c.remote.exited() }

// remote tracks the far command: its stderr and how it ended.
type remote struct {
	label string
	tail  *tail
	log   *slog.Logger

	done    chan struct{}
	mu      sync.Mutex
	exitErr error
	// stderrDone closes when drainStderr has read the command's stderr to its
	// end. done waits for it, so a caller that sees the exit also sees
	// everything the command wrote before exiting.
	stderrDone chan struct{}
}

func (r *remote) wait(sess *ssh.Session) {
	err := sess.Wait()
	// The exit status and the end of stderr come from the same channel close,
	// but the drain runs on its own goroutine: without this, a command's last
	// words could still be in flight when Stderr is read after a clean EOF.
	// Bounded, in case the far side keeps stderr open past its exit.
	select {
	case <-r.stderrDone:
	case <-time.After(settleGrace):
	}
	r.mu.Lock()
	r.exitErr = err
	r.mu.Unlock()
	close(r.done)
}

// settle waits a bounded time for the command's exit status to be recorded.
// The status normally lands within microseconds of the stream ending -- the
// same event produces both -- so this is a race margin, not a timeout.
func (r *remote) settle() {
	select {
	case <-r.done:
	case <-time.After(settleGrace):
	}
}

func (r *remote) exited() (error, bool) {
	select {
	case <-r.done:
	default:
		return nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.exitErr, true
}

func (r *remote) drainStderr(rd interface{ Read([]byte) (int, error) }) {
	defer close(r.stderrDone)
	sc := bufio.NewScanner(newReader(rd))
	sc.Buffer(make([]byte, 0, 4096), 4<<10)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			continue
		}
		r.tail.add(line)
		r.log.Debug("ssh carrier remote stderr", "line", line)
	}
}

// annotate explains an I/O error with what the far command said and how it
// exited -- the same reasoning as the cmd: carrier, where a bare EOF told an
// operator nothing.
func (r *remote) annotate(err error) error {
	r.settle()
	exitErr, exited := r.exited()
	detail := r.tail.String()
	switch {
	case exited && exitErr != nil && detail != "":
		return fmt.Errorf("ssh carrier %s exited (%w); its last output was: %s: %w", r.label, exitErr, detail, err)
	case exited && exitErr != nil:
		return fmt.Errorf("ssh carrier %s exited (%w) without explaining why: %w", r.label, exitErr, err)
	case exited && detail != "":
		return fmt.Errorf("ssh carrier %s ended; its last output was: %s: %w", r.label, detail, err)
	case exited:
		return fmt.Errorf("ssh carrier %s ended: %w", r.label, err)
	case detail != "":
		return fmt.Errorf("ssh carrier %s is still running; its last output was: %s: %w", r.label, detail, err)
	default:
		return fmt.Errorf("ssh carrier %s: %w", r.label, err)
	}
}

// hostKeyCallback builds the host-key policy. There is deliberately no way to
// accept an unknown key: a carrier that did would hand the whole tunnel to
// whoever answered on that address.
func (cfg Config) hostKeyCallback() (ssh.HostKeyCallback, error) {
	if cfg.HostKeyCallback != nil {
		return cfg.HostKeyCallback, nil
	}
	if len(cfg.KnownHosts) == 0 && len(cfg.HostKeys) == 0 {
		return nil, fmt.Errorf("sshcarrier: no known_hosts configured; the carrier will not accept an unverified host key")
	}
	files := cfg.KnownHosts
	if len(cfg.HostKeys) > 0 {
		// knownhosts only reads files, so inline lines are written to one for
		// the life of the process. It is 0600 in a temporary directory: the
		// content is public key material, but a file an attacker could rewrite
		// would be a way to re-point the trust anchor.
		f, err := writeInlineHostKeys(cfg.HostKeys)
		if err != nil {
			return nil, err
		}
		files = append(append([]string{}, files...), f)
	}
	cb, err := knownhosts.New(files...)
	if err != nil {
		return nil, fmt.Errorf("sshcarrier: reading known_hosts %v: %w", files, err)
	}
	return cb, nil
}

// capturingHostKey remembers the key the server offered, so a refusal can say
// what it saw rather than sending the operator to fetch it again from the same
// unverified place.
func capturingHostKey(inner ssh.HostKeyCallback, seen *ssh.PublicKey) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		*seen = key
		return inner(hostname, remote, key)
	}
}

// authMethods assembles the credentials to offer, agent first.
func (cfg Config) authMethods() ([]ssh.AuthMethod, error) {
	if len(cfg.authOverride) > 0 {
		return cfg.authOverride, nil
	}
	// Every key -- agent and file alike -- goes into ONE publickey method.
	//
	// x/crypto/ssh tries each method *name* at most once: given two
	// ssh.AuthMethods that both report "publickey", the second is silently
	// skipped. A method per identity file therefore offers only the first key,
	// and an agent alongside identity files offers only the agent's, so a host
	// that wants any other key fails with "no supported methods remain" and
	// the reason is invisible. Collecting them into a single callback offers
	// them all in turn, which is what ssh(1) does with several IdentityFile
	// lines and an agent.
	var signers []ssh.Signer
	if cfg.Agent {
		if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
			if c, err := net.Dial("unix", sock); err == nil {
				agentSigners, err := agent.NewClient(c).Signers()
				if err != nil && cfg.Logger != nil {
					cfg.Logger.Warn("ssh agent offered no keys", "error", err)
				}
				signers = append(signers, agentSigners...)
			} else if cfg.Logger != nil {
				cfg.Logger.Warn("ssh agent unreachable", "socket", sock, "error", err)
			}
		}
	}
	for _, path := range cfg.IdentityFiles {
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("sshcarrier: reading identity %s: %w", path, err)
		}
		signer, err := ssh.ParsePrivateKey(pem)
		if err != nil {
			return nil, fmt.Errorf("sshcarrier: parsing identity %s: %w", path, err)
		}
		signers = append(signers, signer)
	}
	var auths []ssh.AuthMethod
	if len(signers) > 0 {
		auths = append(auths, ssh.PublicKeys(signers...))
	}
	if len(auths) == 0 && cfg.Prompter == nil {
		return nil, fmt.Errorf("sshcarrier: no credentials configured (no agent, no identity files, no operator prompter)")
	}
	return auths, nil
}

// writeInlineHostKeys materialises configured known_hosts lines as a file,
// because x/crypto/ssh/knownhosts parses only files. The file lives for the
// life of the process; the operator's copy of record stays in the
// configuration, where their config management can push it to a fleet in one
// change.
func writeInlineHostKeys(lines []string) (string, error) {
	dir, err := os.MkdirTemp("", "htc-ccb-known-hosts")
	if err != nil {
		return "", fmt.Errorf("sshcarrier: staging inline host keys: %w", err)
	}
	path := filepath.Join(dir, "known_hosts")
	body := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		return "", fmt.Errorf("sshcarrier: writing inline host keys: %w", err)
	}
	return path, nil
}

func firstOf(ss []string) string {
	if len(ss) == 0 {
		return ""
	}
	return ss[0]
}

func normalizeAddr(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", fmt.Errorf("sshcarrier: no address configured")
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr, nil
	}
	return net.JoinHostPort(addr, DefaultPort), nil
}

func orInt(n, def int) int {
	if n <= 0 {
		return def
	}
	return n
}
