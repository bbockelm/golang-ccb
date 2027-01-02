package ccbserver

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/bbockelm/golang-ccb/jobproxy"
)

// envExecJobProxyChild, set for a test run, has the job proxy tests start
// the child as the broker does, as a confined process of its own, rather
// than in the test's process; envJobProxyNoLandlock confines it with the
// seccomp allowlist alone, as on a kernel without Landlock.
const (
	envExecJobProxyChild  = "JOBPROXY_TEST_EXEC_CHILD"
	envJobProxyNoLandlock = "JOBPROXY_TEST_NO_LANDLOCK"
	envJobProxyChild      = "CCB_TEST_JOB_PROXY_CHILD" // run as the job proxy's child; value is its idle timeout
)

// runJobProxyChild is the job proxy's child, confined, as htc-ccb runs it.
func runJobProxyChild(idle string) int {
	d, err := time.ParseDuration(idle)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	err = jobproxy.RunChildProcess(context.Background(), jobproxy.ChildOptions{UID: -1, GID: -1,
		RequireConfinement: true, SkipLandlock: os.Getenv(envJobProxyNoLandlock) != "",
		IdleTimeout: d, HandshakeTimeout: 5 * time.Second,
		Logger: slog.New(slog.NewTextHandler(os.Stderr, nil))})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}
