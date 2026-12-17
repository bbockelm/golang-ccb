//go:build unix && !linux

package main

import "errors"

// The interfaces are Linux's. The plugin builds and is tested elsewhere.

var errNeedsLinux = errors.New("jobs' networks need Linux")

const execChildMode = "exec-child"

func makeTun(string) (tunnel, error) { return nil, errNeedsLinux }

func runExec(string, string, []string) (int, error) { return 0, errNeedsLinux }

func execChild([]string) error { return errNeedsLinux }
