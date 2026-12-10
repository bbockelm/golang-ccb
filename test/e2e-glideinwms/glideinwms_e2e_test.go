//go:build glideinwmse2e

// Package glideinwmse2e runs a GlideinWMS pool whose glideins land on a worker
// node with no outbound network except a squid, and checks that they join the
// pool and run a job through htc-ccb's WebSocket carrier.
//
// It runs inside the compose topology in this directory, on the pool host,
// after the pool's daemons are started. Only the frontend's configuration
// knows about htc-ccb: the factory and the site are stock.
package glideinwmse2e

import (
	"bufio"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	site    = "E2E_HPC"
	carrier = "ccb.pool.test:443"
	// pool.sh records how the outside htc-ccb is addressed: its own port, or
	// a prefix of its shared-port address.
	outsideCCBFile = "/shared/pool/outside-ccb"
	squidLog       = "/squidlogs/access.log"
)

// condor runs an HTCondor tool and returns its standard output.
func condor(t *testing.T, args ...string) (string, error) {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).Output()
	if ee, ok := err.(*exec.ExitError); ok {
		return string(out), fmt.Errorf("%s: %v: %s", strings.Join(args, " "), err, ee.Stderr)
	}
	return string(out), err
}

// eventually polls f until it returns true or the deadline passes. The last
// diagnosis f gave is reported on failure.
func eventually(t *testing.T, timeout time.Duration, what string, f func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	last := ""
	for {
		ok, why := f()
		if ok {
			return
		}
		if why != last {
			t.Logf("waiting for %s: %s", what, why)
			last = why
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen within %v: %s", what, timeout, last)
		}
		time.Sleep(10 * time.Second)
	}
}

// TestWorkerHasNoRouteOut runs first: if the worker could reach the pool
// directly, nothing after it proves the tunnel was used.
func TestWorkerHasNoRouteOut(t *testing.T) {
	var got string
	eventually(t, 2*time.Minute, "the worker's isolation report", func() (bool, string) {
		b, err := os.ReadFile("/shared/worker/isolation")
		if err != nil {
			return false, err.Error()
		}
		got = strings.TrimSpace(string(b))
		return true, ""
	})
	if got != "ok" {
		t.Fatalf("the worker node is not isolated: %s", got)
	}
}

// job is the test job, submitted before any glidein exists: the frontend
// requests glideins only for idle jobs it can match.
var job struct {
	id, dir, sentinel string
}

// TestSubmitJob submits a job from the access point as an ordinary user.
func TestSubmitJob(t *testing.T) {
	dir, err := os.MkdirTemp("/home/alice", "job")
	if err != nil {
		t.Fatal(err)
	}
	sentinel := fmt.Sprintf("tunneled-%d", time.Now().UnixNano())
	files := map[string]string{
		"input.txt": sentinel + "\n",
		"job.sh":    "#!/bin/sh\ncat input.txt\n",
		"job.sub": strings.Join([]string{
			"executable = job.sh",
			"transfer_input_files = input.txt",
			"output = job.out",
			"error = job.err",
			"log = job.log",
			"request_cpus = 1",
			"request_memory = 64",
			"request_disk = 10240",
			"job_machine_attrs = GLIDEIN_Site",
			"queue",
		}, "\n") + "\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("chown", "-R", "alice:alice", dir).CombinedOutput(); err != nil {
		t.Fatalf("chown: %v: %s", err, out)
	}

	eventually(t, 5*time.Minute, "the access point to accept a job", func() (bool, string) {
		cmd := exec.Command("runuser", "-u", "alice", "--", "condor_submit", "-terse", "job.sub")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			return false, fmt.Sprintf("condor_submit: %v: %s", err, out)
		}
		job.id = strings.TrimSpace(strings.SplitN(string(out), " ", 2)[0])
		return true, ""
	})
	job.dir, job.sentinel = dir, sentinel
	t.Logf("submitted %s", job.id)
}

// glideinAds returns "Name MyAddress" for each glidein startd of the site.
func glideinAds(t *testing.T) ([][2]string, error) {
	out, err := condor(t, "condor_status", "-startd", "-constraint",
		fmt.Sprintf("GLIDEIN_Site =?= %q", site), "-af:t", "Name", "MyAddress")
	if err != nil {
		return nil, err
	}
	var ads [][2]string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if f := strings.SplitN(line, "\t", 2); len(f) == 2 {
			ads = append(ads, [2]string{f[0], f[1]})
		}
	}
	return ads, nil
}

// ccbContact returns the CCBID of a sinful string, decoded.
func ccbContact(sinful string) string {
	s := strings.TrimSuffix(strings.TrimPrefix(sinful, "<"), ">")
	_, query, ok := strings.Cut(s, "?")
	if !ok {
		return ""
	}
	for _, kv := range strings.Split(query, "&") {
		k, v, _ := strings.Cut(kv, "=")
		if k == "CCBID" {
			if d, err := url.QueryUnescape(v); err == nil {
				return d
			}
			return v
		}
	}
	return ""
}

// TestGlideinJoinsThroughTunnel waits for a glidein's startd in the pool
// collector and checks it is reachable only by way of the outside broker:
// its contact is nested under the outside broker, one id per hop.
func TestGlideinJoinsThroughTunnel(t *testing.T) {
	var ads [][2]string
	eventually(t, 25*time.Minute, "a glidein startd from "+site, func() (bool, string) {
		var err error
		ads, err = glideinAds(t)
		if err != nil {
			return false, err.Error()
		}
		if len(ads) == 0 {
			return false, "none in the collector yet"
		}
		return true, ""
	})
	b, err := os.ReadFile(outsideCCBFile)
	if err != nil {
		t.Fatalf("reading the outside broker's address: %v", err)
	}
	outsideCCB := strings.TrimSpace(string(b))
	for _, ad := range ads {
		contact := ccbContact(ad[1])
		t.Logf("glidein %s advertises %s (CCBID %s)", ad[0], ad[1], contact)
		if contact == "" {
			t.Errorf("glidein %s has no CCB contact: %s", ad[0], ad[1])
			continue
		}
		// Every broker in the contact must be the tunnel: the outside broker,
		// then the carrier pipe, the glidein's broker and the startd.
		for _, c := range strings.Fields(contact) {
			if !strings.HasPrefix(c, outsideCCB) || strings.Count(c, "#") < 2 {
				t.Errorf("glidein %s's contact %q is not nested under %s", ad[0], c, outsideCCB)
			}
		}
	}
}

// squidLines returns the access log's entries that mention substr.
func squidLines(t *testing.T, substr string) []string {
	t.Helper()
	f, err := os.Open(squidLog)
	if err != nil {
		t.Fatalf("reading squid's log: %v", err)
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.Contains(sc.Text(), substr) {
			lines = append(lines, sc.Text())
		}
	}
	return lines
}

// TestCarrierWentThroughSquid checks squid's own record: the glideins
// tunneled to the broker on 443 and CONNECTed nowhere else.
func TestCarrierWentThroughSquid(t *testing.T) {
	connects := squidLines(t, " CONNECT ")
	if len(connects) == 0 {
		t.Fatal("squid logged no CONNECT; the carrier did not use the proxy")
	}
	tunnels := 0
	for _, l := range connects {
		if !strings.Contains(l, " "+carrier+" ") {
			t.Errorf("CONNECT to something other than the broker: %s", l)
			continue
		}
		if strings.Contains(l, "TCP_TUNNEL/200") {
			tunnels++
		}
	}
	if tunnels == 0 {
		t.Errorf("no CONNECT to %s succeeded:\n%s", carrier, strings.Join(connects, "\n"))
	}
	// glidein_startup.sh fetched its files from the factory and frontend
	// through the same proxy.
	if len(squidLines(t, "http://factory.test/")) == 0 || len(squidLines(t, "http://frontend.test/")) == 0 {
		t.Errorf("squid did not see the glidein download from both web servers")
	}
}

// TestJobRuns waits for the job to finish on a glidein. The pool requires
// encryption, so the shadow and starter talk end to end through both brokers;
// file transfer goes both ways.
func TestJobRuns(t *testing.T) {
	if job.id == "" {
		t.Fatal("no job was submitted")
	}
	jobID := job.id
	eventually(t, 15*time.Minute, "job "+jobID+" to complete", func() (bool, string) {
		hist, err := condor(t, "condor_history", jobID, "-af", "JobStatus")
		if err == nil && strings.TrimSpace(hist) == "4" {
			return true, ""
		}
		q, err := condor(t, "condor_q", jobID, "-af", "JobStatus", "HoldReason")
		if err != nil {
			return false, err.Error()
		}
		return false, "status " + strings.TrimSpace(q)
	})

	got, err := os.ReadFile(filepath.Join(job.dir, "job.out"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), job.sentinel) {
		t.Errorf("job output does not carry the input file's sentinel %q:\n%s", job.sentinel, got)
	}
	ran, _ := condor(t, "condor_history", jobID, "-af", "LastRemoteHost", "MachineAttrGLIDEIN_Site0")
	t.Logf("job ran on %s", strings.TrimSpace(ran))
	if !strings.Contains(ran, site) {
		t.Errorf("job did not run on a %s glidein: %s", site, ran)
	}
}
