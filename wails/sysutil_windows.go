package main

// Utilitas khusus Windows.

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

const createNoWindow = 0x08000000

// newCmd: aplikasi GUI yang menjalankan program konsol (ssh, ssh-keygen, helper)
// akan memunculkan jendela hitam untuk tiap proses kalau tidak dicegah.
func newCmd(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	return c
}

// Windows tidak punya SIGTERM untuk proses biasa: hentikan langsung. Helper sendiri
// berhenti rapi lewat stdin yang ditutup, bukan lewat ini.
func stopProc(p *os.Process) { _ = p.Kill() }

// Di Windows DNS dipasang helper di adapter TUN, tidak butuh nama network service.
func activeServiceName() (string, error) { return "", nil }

// Sisa proses ssh dari sesi sebelumnya (aplikasi ditutup paksa) memegang port SOCKS.
func killStray() {
	ps := fmt.Sprintf(`Get-CimInstance Win32_Process -Filter "Name='ssh.exe'" | `+
		`Where-Object { $_.CommandLine -like '*-L %d:127.0.0.1:%d -N*' } | `+
		`ForEach-Object { Stop-Process -Id $_.ProcessId -Force }`, socksPort, remoteSocksPort)
	_ = newCmd("powershell", "-NoProfile", "-NonInteractive", "-Command", ps).Run()
}

const privHintMissing = "TunnelKu harus dijalankan sebagai administrator untuk menyalakan VPN. Tutup aplikasi, lalu buka lagi dan pilih Yes di dialog Windows."
const privHintOutdated = privHintMissing
