//go:build !unix

package jobproxy

const envDialer = "JOBPROXY_TEST_DIALER"

func runDialer(string) int { return 1 }
