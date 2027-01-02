//go:build !unix

package main

import "errors"

func prepareFSDir(string, int) error {
	return errors.New("the job proxy's FS directory needs a Unix system")
}

func brokerUID() int { return -1 }
