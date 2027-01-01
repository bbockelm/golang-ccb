package jobproxy

import (
	"bytes"
	"errors"
	"testing"
)

func TestRegistry(t *testing.T) {
	var r Registry
	a := bytes.Repeat([]byte("a1"), 32)
	if _, _, err := r.Register([]byte("short"), "slot1", ""); !errors.Is(err, ErrBadSecret) {
		t.Errorf("a short secret: %v", err)
	}
	if _, _, err := r.Register(bytes.Repeat([]byte("A1"), 32), "slot1", ""); !errors.Is(err, ErrBadSecret) {
		t.Errorf("an upper-case secret: %v", err)
	}
	c, release1, err := r.Register(a, "slot1", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Register(a, "slot2", ""); !errors.Is(err, ErrSecretTaken) {
		t.Errorf("another account's registration of the secret: %v", err)
	}
	c2, release2, err := r.Register(a, "slot1", "job#1")
	if err != nil || c2 != c || c.JobID != "job#1" {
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
	if _, release, err := r.Register(a, "slot2", ""); err != nil {
		t.Errorf("a revoked secret could not be registered again: %v", err)
	} else {
		release()
	}
}
