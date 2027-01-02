//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrepareFSDir(t *testing.T) {
	me := os.Geteuid()
	sticky := func(t *testing.T, dir string) {
		t.Helper()
		fi, err := os.Lstat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !fi.IsDir() || fi.Mode()&(os.ModeSticky|0o777) != os.ModeSticky|0o777 {
			t.Errorf("%s: %v", dir, fi.Mode())
		}
	}
	t.Run("missing", func(t *testing.T) {
		dir := filepath.Join(localDir(t), "fs")
		if err := prepareFSDir(dir, me); err != nil {
			t.Fatal(err)
		}
		sticky(t, dir)
	})
	t.Run("too narrow", func(t *testing.T) {
		dir := filepath.Join(localDir(t), "fs")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := prepareFSDir(dir, me); err != nil {
			t.Fatal(err)
		}
		sticky(t, dir)
	})
	t.Run("symlink", func(t *testing.T) {
		parent := localDir(t)
		target := filepath.Join(parent, "elsewhere")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(parent, "fs")
		if err := os.Symlink(target, dir); err != nil {
			t.Fatal(err)
		}
		if err := prepareFSDir(dir, me); err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Errorf("a symlink: %v", err)
		}
		if fi, err := os.Stat(target); err != nil || fi.Mode().Perm() != 0o700 || fi.Mode()&os.ModeSticky != 0 {
			t.Errorf("the symlink's target was changed: %v %v", fi.Mode(), err)
		}
	})
	t.Run("a file", func(t *testing.T) {
		dir := filepath.Join(localDir(t), "fs")
		if err := os.WriteFile(dir, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := prepareFSDir(dir, me); err == nil {
			t.Error("a file was taken")
		}
	})
	t.Run("open parent", func(t *testing.T) {
		parent := filepath.Join(localDir(t), "p")
		if err := os.Mkdir(parent, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(parent, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := prepareFSDir(filepath.Join(parent, "fs"), me); err == nil || !strings.Contains(err.Error(), "sticky") {
			t.Errorf("a parent others may write: %v", err)
		}
		if err := os.Chmod(parent, 0o777|os.ModeSticky); err != nil {
			t.Fatal(err)
		}
		if err := prepareFSDir(filepath.Join(parent, "fs"), me); err != nil {
			t.Errorf("a sticky parent: %v", err)
		}
	})
}

// A directory of another user, or in one, is refused.
func TestPrepareFSDirOwner(t *testing.T) {
	me := os.Geteuid()
	t.Run("owner", func(t *testing.T) {
		if me == 0 {
			t.Skip("every directory here is root's")
		}
		parent := localDir(t)
		dir := filepath.Join(parent, "fs")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		// As a broker of another user, the parent, this user's, is refused.
		if err := prepareFSDir(dir, me+1); err == nil || !strings.Contains(err.Error(), "owned by") {
			t.Errorf("a directory of another user: %v", err)
		}
		if fi, _ := os.Stat(dir); fi.Mode()&os.ModeSticky != 0 {
			t.Error("the directory was changed")
		}
	})
	t.Run("owner as root", func(t *testing.T) {
		if me != 0 {
			t.Skip("needs root to give the directory away")
		}
		dir := filepath.Join(localDir(t), "fs")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(dir, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		if err := prepareFSDir(dir, 0); err == nil || !strings.Contains(err.Error(), "owned by") {
			t.Errorf("a directory of another user: %v", err)
		}
	})
}
