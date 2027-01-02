package jobproxy

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

func TestRegistry(t *testing.T) {
	var r Registry
	a := bytes.Repeat([]byte("a1"), 32)
	if _, _, err := r.Register([]byte("short"), "slot1", 1001, ""); !errors.Is(err, ErrBadSecret) {
		t.Errorf("a short secret: %v", err)
	}
	if _, _, err := r.Register(bytes.Repeat([]byte("A1"), 32), "slot1", 1001, ""); !errors.Is(err, ErrBadSecret) {
		t.Errorf("an upper-case secret: %v", err)
	}
	c, release1, err := r.Register(a, "slot1", 1001, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Register(a, "slot2", 1001, ""); !errors.Is(err, ErrSecretTaken) {
		t.Errorf("another account's registration of the secret: %v", err)
	}
	c2, release2, err := r.Register(a, "slot1", 1001, "job#1")
	if err != nil || c2 != c || c.JobID != "" { // the first registration's
		t.Fatalf("the same account again: %v, %v, %q", err, c2 == c, c.JobID)
	}
	if r.Lookup(a) != c || r.Lookup(bytes.Repeat([]byte("a2"), 32)) != nil || r.Lookup(nil) != nil {
		t.Error("lookups")
	}
	release1()
	release1() // a second call does nothing
	if r.Lookup(a) != c || c.Context().Err() != nil {
		t.Fatal("revoked while a registration still holds it")
	}
	release2()
	if r.Lookup(a) != nil || c.Context().Err() == nil || r.Len() != 0 {
		t.Error("not revoked when the last registration let go")
	}
	if _, release, err := r.Register(a, "slot2", 1001, ""); err != nil {
		t.Errorf("a revoked secret could not be registered again: %v", err)
	} else {
		release()
	}
}

func secretN(i int) []byte {
	b := bytes.Repeat([]byte("0"), SecretLen)
	copy(b[SecretLen-4:], fmt.Sprintf("%04x", i))
	return b
}

// Registrations held are capped per account and in all; each hold counts,
// and a release makes room.
func TestRegistryCaps(t *testing.T) {
	r := Registry{MaxPerAccount: 2, MaxTotal: 3}
	_, rel1, err1 := r.Register(secretN(1), "a", 1001, "")
	_, rel2, err2 := r.Register(secretN(1), "a", 1001, "") // the same secret held twice
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	if _, _, err := r.Register(secretN(2), "a", 1001, ""); !errors.Is(err, ErrTooMany) {
		t.Errorf("a third for one account: %v", err)
	}
	_, rel3, err := r.Register(secretN(3), "b", 1001, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Register(secretN(4), "c", 1001, ""); !errors.Is(err, ErrTooMany) {
		t.Errorf("a fourth in all: %v", err)
	}
	rel1()
	_, rel4, err := r.Register(secretN(4), "c", 1001, "")
	if err != nil {
		t.Errorf("after a release: %v", err)
	}
	rel2()
	rel3()
	rel4()
	if r.Len() != 0 || r.held != 0 || len(r.byAccount) != 0 {
		t.Errorf("after every release: %d secrets, %d held, %v", r.Len(), r.held, r.byAccount)
	}
}
