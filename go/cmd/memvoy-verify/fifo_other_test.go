//go:build !unix

package main

import "testing"

func mkfifo(t *testing.T, _ string) {
	t.Skip("FIFOs need a unix system")
}
