package ccbserver

import (
	"net"
	"testing"
)

// Which addresses daemons' connections are refused, by the address they name
// and by the one connected to. What is stricter for jobs is in jobExitPolicy.
// An IPv6 target still has its brackets when it is judged by name, so it is
// judged as an address only when connected to.
func TestDaemonLocalAddresses(t *testing.T) {
	for host, want := range map[string]struct{ named, dialed bool }{ // refused?
		"127.0.0.1": {true, true}, "127.9.9.9": {true, true}, "::1": {false, true},
		"0.0.0.0": {true, true}, "::": {false, true},
		"169.254.169.254": {true, true}, "fe80::1": {false, true}, "febf::1": {false, true},
		"224.0.0.1": {true, true}, "ff02::1": {false, true},
		"::ffff:127.0.0.1": {false, true}, "::ffff:169.254.1.1": {false, true}, "::ffff:0.0.0.0": {false, true},
		"localhost": {true, true}, "LOCALHOST": {true, true},
		// A zone makes it no address to either check; the second refuses that.
		"fe80::1%eth0": {false, true}, "2001:db8::1%eth0": {false, true},
		"0.1.2.3": {}, "10.0.0.1": {}, "192.168.1.1": {}, "100.64.0.1": {}, "198.18.0.1": {}, "192.0.2.1": {},
		"239.1.1.1": {}, "240.0.0.1": {}, "255.255.255.255": {}, "8.8.8.8": {}, "::ffff:10.0.0.1": {},
		"fd00::1": {}, "fec0::1": {}, "ff05::1": {}, "2001:db8::1": {}, "2001:4860:4860::8888": {},
		"64:ff9b::127.0.0.1": {}, "64:ff9b:1::1": {}, "2002:7f00:1::1": {}, "2001:0:7f00:1::1": {},
	} {
		srv := &Server{}
		_, _, err := srv.outboundTargetAllowed("<" + net.JoinHostPort(host, "80") + ">")
		if (err != nil) != want.named {
			t.Errorf("a target at %s: %v", host, err)
		}
		if err := RefuseLocalAddresses("tcp", net.JoinHostPort(host, "80"), nil); (err != nil) != want.dialed {
			t.Errorf("a connection to %s: %v", host, err)
		}
	}
	for _, tc := range []struct {
		allow, host string
		ok          bool
	}{
		{"10.0.0.0/8", "10.1.2.3", true}, {"10.0.0.0/8", "11.0.0.1", false},
		{"0.0.0.0/0", "10.1.2.3", true}, {"0.0.0.0/0", "2001:db8::1", false}, {"0.0.0.0/0", "127.0.0.1", false},
		{"::/0", "10.1.2.3", false},
		{"10.0.0.0/8", "a.example.org", false}, {"*.example.org", "A.example.ORG", true}, {"192.168.*", "192.168.3.4", true},
		{"a.example.org", "A.Example.org", true}, {"10.1.2.3", "10.1.2.3", true},
		{"*", "169.254.169.254", false}, {"*", "10.0.0.1", true},
	} {
		srv := &Server{cfg: Config{OutboundTargetAllowlist: []string{tc.allow}}}
		if _, _, err := srv.outboundTargetAllowed("<" + net.JoinHostPort(tc.host, "80") + ">"); (err == nil) != tc.ok {
			t.Errorf("with %s, a target at %s: %v", tc.allow, tc.host, err)
		}
	}
}
