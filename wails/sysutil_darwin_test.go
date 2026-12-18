//go:build darwin

package main

import (
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// ssh (proses anak) harus mewarisi batas fd yang sudah dinaikkan, bukan 256 dari launchd.
func TestChildInheritsRaisedFileLimit(t *testing.T) {
	var orig syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &orig); err != nil {
		t.Skip(err)
	}
	defer syscall.Setrlimit(syscall.RLIMIT_NOFILE, &orig)
	low := orig
	low.Cur = 256
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &low); err != nil {
		t.Skip(err)
	}
	raiseFileLimit()
	out, err := newCmd("/bin/sh", "-c", "ulimit -n").Output()
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil && strings.TrimSpace(string(out)) != "unlimited" {
		t.Fatalf("output aneh: %q", out)
	}
	if err == nil && n < 10240 {
		t.Fatalf("batas fd proses anak %d, mau >= 10240", n)
	}
}
