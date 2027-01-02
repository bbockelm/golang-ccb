package jobproxy

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// Limits of an HTTP request head.
const (
	maxHTTPHead    = 8192
	maxHTTPHeaders = 64
)

// proxyRealm names the proxy in the challenge of a 407.
const proxyRealm = "htc-ccb job proxy"

// serveHTTP reads an HTTP CONNECT request from br, answering on w and asking
// ask, as serveSOCKS5 does.
func serveHTTP(br *bufio.Reader, w io.Writer, ask asker) (ok bool, err error) {
	method, target, auth, err := readHTTPHead(br)
	if err != nil {
		if errors.Is(err, errRefused) {
			httpError(w, 400, "Bad Request", err.Error())
		}
		return false, err
	}
	if method != "CONNECT" {
		msg := "This proxy only tunnels connections (CONNECT). Use https:// URLs, or ALL_PROXY=socks5h://... for other protocols."
		httpError(w, 405, "Method Not Allowed", msg)
		return false, fmt.Errorf("%w: method %q", errRefused, method)
	}
	host, port, err := splitAuthority(target)
	if err != nil {
		httpError(w, 400, "Bad Request", err.Error())
		return false, err
	}
	secret, ok := basicPassword(auth)
	if !ok {
		httpChallenge(w)
		return false, fmt.Errorf("%w: no credential", errRefused)
	}
	if br.Buffered() > MaxEarly {
		httpError(w, 400, "Bad Request", "too much sent before the reply")
		return false, fmt.Errorf("%w: %d bytes sent before the reply", errRefused, br.Buffered())
	}
	code := ask.connect(Request{Proto: ProtoHTTP, Secret: secret, Host: host, Port: port})
	switch code {
	case CodeOK:
		_, err := io.WriteString(w, "HTTP/1.1 200 Connection established\r\n\r\n")
		return true, err
	case CodeBadCredential:
		httpChallenge(w)
	default:
		status, text := httpStatus(code)
		httpError(w, status, text, "The proxy did not connect: "+code.String()+".")
	}
	return false, fmt.Errorf("%w: %v", errRefused, code)
}

// readHTTPHead reads a request line and headers, and returns the method, the
// request target, and the value of Proxy-Authorization.
func readHTTPHead(br *bufio.Reader) (method, target, auth string, err error) {
	total := 0
	line := func() (string, error) {
		b, err := br.ReadSlice('\n')
		total += len(b)
		if total > maxHTTPHead || errors.Is(err, bufio.ErrBufferFull) {
			return "", fmt.Errorf("%w: request head longer than %d bytes", errRefused, maxHTTPHead)
		}
		if err != nil {
			return "", err
		}
		return string(bytes.TrimRight(b, "\r\n")), nil
	}
	first, err := line()
	if err != nil {
		return "", "", "", err
	}
	parts := strings.Split(first, " ")
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/1.") || parts[0] == "" || parts[1] == "" {
		return "", "", "", fmt.Errorf("%w: not an HTTP/1 request line", errRefused)
	}
	method, target = parts[0], parts[1]
	for n := 0; ; n++ {
		h, err := line()
		if err != nil {
			return "", "", "", err
		}
		if h == "" {
			return method, target, auth, nil
		}
		if n >= maxHTTPHeaders {
			return "", "", "", fmt.Errorf("%w: more than %d headers", errRefused, maxHTTPHeaders)
		}
		name, value, found := strings.Cut(h, ":")
		if !found {
			return "", "", "", fmt.Errorf("%w: a header without a colon", errRefused)
		}
		if strings.EqualFold(strings.TrimSpace(name), "Proxy-Authorization") {
			auth = strings.TrimSpace(value)
		}
	}
}

// splitAuthority parses a CONNECT target, host:port or [v6]:port.
func splitAuthority(target string) (string, uint16, error) {
	host, p, err := net.SplitHostPort(target)
	if err != nil {
		return "", 0, fmt.Errorf("%w: the target %q is not host:port", errRefused, target)
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil || port == 0 || !ValidHost(host) {
		return "", 0, fmt.Errorf("%w: the target %q is not host:port", errRefused, target)
	}
	return host, uint16(port), nil
}

// basicPassword returns the password of a Basic credential.
func basicPassword(auth string) ([]byte, bool) {
	scheme, cred, ok := strings.Cut(auth, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return nil, false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred))
	if err != nil {
		return nil, false
	}
	_, pass, ok := bytes.Cut(raw, []byte(":"))
	if !ok || len(pass) == 0 || len(pass) > MaxSecret {
		return nil, false
	}
	return pass, true
}

func httpStatus(c Code) (int, string) {
	switch c {
	case CodeNotAllowed:
		return 403, "Forbidden"
	case CodeLimited:
		return 429, "Too Many Requests"
	}
	return 502, "Bad Gateway"
}

func httpChallenge(w io.Writer) {
	msg := "The proxy needs the job's credential."
	_, _ = fmt.Fprintf(w, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=%q\r\n"+
		"Content-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", proxyRealm, len(msg), msg)
}

func httpError(w io.Writer, status int, text, msg string) {
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, text, len(msg), msg)
}
