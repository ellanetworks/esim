//go:build !linux

package main

import "errors"

func mlockall() error {
	return errors.New("memory locking is only supported on Linux")
}
