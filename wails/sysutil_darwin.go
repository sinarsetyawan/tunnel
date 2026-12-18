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

// Aplikasi yang dibuka dari Finder/Dock mewarisi batas launchd: 256 berkas terbuka.
// Runtime Go menaikkan batas itu untuk prosesnya sendiri, tapi mengembalikannya ke
// 256 untuk proses anak - termasuk ssh -L yang memegang satu fd per koneksi SOCKS.
// Saat browser membuka ratusan koneksi, ssh kehabisan fd ("accept: Too many open
// files"), berhenti menerima koneksi, dan seluruh tunnel macet.
//
// Memanggil Setrlimit sendiri membuat Go berhenti mengembalikan batas lama, jadi
// ssh dan helper ikut mewarisi batas yang sudah dinaikkan.
func init() { raiseFileLimit() }

func raiseFileLimit() {
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		return
	}
	want := uint64(10240) // OPEN_MAX: selalu diterima macOS
	if n, err := syscall.SysctlUint32("kern.maxfilesperproc"); err == nil && uint64(n) > want {
		want = uint64(n)
	}
	if want > lim.Max {
		want = lim.Max
	}
	if lim.Cur > want {
		want = lim.Cur
	}
	lim.Cur = want
	if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim) != nil {
		lim.Cur = 10240
		_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim)
	}
}

func stopProc(p *os.Process) { _ = p.Signal(syscall.SIGTERM) }

// Sisa proses ssh dari sesi sebelumnya (aplikasi di-force quit) memegang port SOCKS.
func killStray() {
	_ = exec.Command("pkill", "-f", fmt.Sprintf("ssh -p [0-9]+ -L %d:127.0.0.1:%d -N", socksPort, remoteSocksPort)).Run()
}

const privHintMissing = `Izin sistem macOS belum dipasang. Buka Pengaturan → Izin sistem macOS, lalu klik "Pasang (sekali saja)".`
const privHintOutdated = `Helper versi baru belum dipasang. Buka Pengaturan → Izin sistem macOS, lalu klik "Pasang ulang".`
