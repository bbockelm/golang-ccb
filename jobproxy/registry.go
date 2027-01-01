package jobproxy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

// SecretLen is the length of a registered secret: 256 bits as lower-case hex.
const SecretLen = 64

// ValidSecret reports whether s is a secret a wrapper may register: 64
// lower-case hexadecimal digits.
func ValidSecret(s []byte) bool {
	if len(s) != SecretLen {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ErrSecretTaken is a secret registered already by another account.
var ErrSecretTaken = errors.New("the secret is registered by another account")

// ErrBadSecret is a secret that is not 64 lower-case hexadecimal digits.
var ErrBadSecret = errors.New("the secret is not 64 lower-case hexadecimal digits")

// ErrTooMany is a registration past MaxPerAccount or MaxTotal.
var ErrTooMany = errors.New("too many job proxy registrations")

// Registry holds the registered secrets. The zero value is ready to use.
type Registry struct {
	// MaxPerAccount and MaxTotal cap the registrations held at once, by one
	// account and by all; each hold counts, a secret registered twice
	// twice. Zero is no cap.
	MaxPerAccount int
	MaxTotal      int

	mu        sync.Mutex
	m         map[[sha256.Size]byte]*Credential
	held      int
	byAccount map[string]int
}

// Credential is one registered secret.
type Credential struct {
	// Account is the local account that registered it, and JobID the job
	// its first registration said it is for, which may be empty. Neither
	// changes.
	Account string
	JobID   string
	// UID is the account's user id. A client's connection must be owned by
	// it.
	UID int

	secret []byte
	refs   int // registrations that hold it

	// Streams counts its connections open now.
	Streams atomic.Int64

	// ctx ends when the last registration is released.
	ctx    context.Context
	cancel context.CancelFunc
}

// Context ends when the credential is revoked.
func (c *Credential) Context() context.Context { return c.ctx }

// Register adds secret for account, whose user id is uid, or adds a hold on it if account has it
// already. release drops the hold; the last release revokes it.
func (r *Registry) Register(secret []byte, account string, uid int, jobID string) (c *Credential, release func(), err error) {
	if !ValidSecret(secret) {
		return nil, nil, ErrBadSecret
	}
	key := sha256.Sum256(secret)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil {
		r.m = map[[sha256.Size]byte]*Credential{}
		r.byAccount = map[string]int{}
	}
	c = r.m[key]
	if c != nil && (subtle.ConstantTimeCompare(c.secret, secret) != 1 || c.Account != account || c.UID != uid) {
		return nil, nil, ErrSecretTaken
	}
	if r.MaxPerAccount > 0 && r.byAccount[account] >= r.MaxPerAccount {
		return nil, nil, fmt.Errorf("%w: account %s holds %d", ErrTooMany, account, r.byAccount[account])
	}
	if r.MaxTotal > 0 && r.held >= r.MaxTotal {
		return nil, nil, fmt.Errorf("%w: %d held", ErrTooMany, r.held)
	}
	if c == nil {
		ctx, cancel := context.WithCancel(context.Background())
		c = &Credential{Account: account, UID: uid, JobID: jobID, secret: append([]byte(nil), secret...), ctx: ctx, cancel: cancel}
		r.m[key] = c
	}
	c.refs++
	r.held++
	r.byAccount[account]++
	var once sync.Once
	return c, func() { once.Do(func() { r.release(key, c) }) }, nil
}

func (r *Registry) release(key [sha256.Size]byte, c *Credential) {
	r.mu.Lock()
	c.refs--
	r.held--
	if r.byAccount[c.Account]--; r.byAccount[c.Account] == 0 {
		delete(r.byAccount, c.Account)
	}
	gone := c.refs == 0
	if gone && r.m[key] == c {
		delete(r.m, key)
	}
	r.mu.Unlock()
	if gone {
		c.cancel()
	}
}

// Lookup returns the credential of secret, or nil. The secret is compared in
// constant time; the lookup is by its SHA-256.
func (r *Registry) Lookup(secret []byte) *Credential {
	if len(secret) == 0 {
		return nil
	}
	key := sha256.Sum256(secret)
	r.mu.Lock()
	c := r.m[key]
	r.mu.Unlock()
	if c == nil || subtle.ConstantTimeCompare(c.secret, secret) != 1 {
		return nil
	}
	if c.ctx.Err() != nil {
		return nil
	}
	return c
}

// Len reports how many secrets are registered.
func (r *Registry) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.m)
}
