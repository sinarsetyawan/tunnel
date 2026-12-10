//go:build darwin

package main

// Utilitas khusus macOS.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// run: jalankan perintah bash, kembalikan stdout (dipangkas). Error = stderr.
func run(cmd string) (string, error) {
	c := exec.Command("/bin/bash", "-c", cmd)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		if msg := strings.TrimSpace(errb.String()); msg != "" {
			return "", errors.New(msg)
		}
		return "", err
	}
	return strings.TrimSpace(out.String()), nil
}

func activeServiceName() (string, error) {
	iface, _ := run("route -n get default 2>/dev/null | awk '/interface:/{print $2}'")
	if iface == "" {
		return "", errors.New("Tidak bisa mendeteksi koneksi jaringan aktif.")
	}
	ports, err := run("networksetup -listallhardwareports")
	if err != nil {
		return "", err
	}
	lines := strings.Split(ports, "\n")
	for i := 0; i+1 < len(lines); i++ {
		if strings.HasPrefix(lines[i], "Hardware Port:") && strings.TrimSpace(lines[i+1]) == "Device: "+iface {
			return strings.TrimSpace(strings.TrimPrefix(lines[i], "Hardware Port:")), nil
		}
	}
	return "", fmt.Errorf("Tidak menemukan network service untuk interface %s.", iface)
}

// runElevated: jalankan skrip shell dengan hak admin lewat dialog password macOS.
func runElevated(shellCmd, prompt string) (string, error) {
	tmp := filepath.Join(os.TempDir(), fmt.Sprintf("tunnelku-admin-%d.sh", time.Now().UnixNano()))
	if err := os.WriteFile(tmp, []byte("#!/bin/bash\nset -e\n"+shellCmd+"\n"), 0o700); err != nil {
		return "", err
	}
	defer os.Remove(tmp)
	osa := fmt.Sprintf(`do shell script "/bin/bash '%s'" with administrator privileges with prompt "%s"`, tmp, prompt)
	c := exec.Command("osascript", "-e", osa)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		if msg := strings.TrimSpace(errb.String()); msg != "" {
			return "", errors.New(msg)
		}
		return "", err
	}
	return strings.TrimSpace(out.String()), nil
}

func newCmd(name string, args ...string) *exec.Cmd { return exec.Command(name, args...) }

func stopProc(p *os.Process) { _ = p.Signal(syscall.SIGTERM) }

// Sisa proses ssh dari sesi sebelumnya (aplikasi di-force quit) memegang port SOCKS.
func killStray() {
	_ = exec.Command("pkill", "-f", fmt.Sprintf("ssh -p %d -L %d:127.0.0.1:%d -N", bypassPort, socksPort, remoteSocksPort)).Run()
}

const privHintMissing = `Izin sistem macOS belum dipasang. Buka Pengaturan → Izin sistem macOS, lalu klik "Pasang (sekali saja)".`
const privHintOutdated = `Helper versi baru belum dipasang. Buka Pengaturan → Izin sistem macOS, lalu klik "Pasang ulang".`
