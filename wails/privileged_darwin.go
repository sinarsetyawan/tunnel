//go:build darwin

package main

// Izin sistem macOS sekali pasang.
//
// Membuat interface utun dan mengubah default route/DNS wajib sebagai root. SEKALI
// pasang (satu dialog password):
//   1. helper disalin ke /Library/PrivilegedHelperTools (milik root, tidak bisa
//      ditulis pengguna - kalau bisa, aturan sudo di bawah jadi lubang);
//   2. satu aturan sudo tanpa-password khusus untuk helper itu saja.
// Setelah itu helper dijalankan lewat `sudo -n` tanpa dialog apa pun.
//
// Helper ditanam di dalam binary aplikasi ini (go:embed) dan dikeluarkan ke folder
// sementara hanya saat dipasang.

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
)

//go:embed assets/helper/tunnelku-core
var helperBin []byte

const (
	helperDir   = "/Library/PrivilegedHelperTools"
	helperPath  = helperDir + "/tunnelku-core"
	sudoersPath = "/etc/sudoers.d/tunnelku"
)

var reUnixUser = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

func currentUser() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	if !reUnixUser.MatchString(u.Username) {
		return "", fmt.Errorf("Nama pengguna %q tidak didukung untuk aturan sudo.", u.Username)
	}
	return u.Username, nil
}

func sha256Hex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func sudoWorks() bool {
	return exec.Command("sudo", "-n", helperPath, "--version").Run() == nil
}

type PrivStatus struct {
	HelperFound  bool   `json:"helperFound"`
	Installed    bool   `json:"installed"`
	UpToDate     bool   `json:"upToDate"`
	Passwordless bool   `json:"passwordless"`
	Ready        bool   `json:"ready"`
	Helper       string `json:"helper"`
	Sudoers      string `json:"sudoers"`
	User         string `json:"user"`
}

func privStatus() PrivStatus {
	u, _ := user.Current()
	st := PrivStatus{HelperFound: len(helperBin) > 0, Helper: helperPath, Sudoers: sudoersPath}
	if u != nil {
		st.User = u.Username
	}
	if b, err := os.ReadFile(helperPath); err == nil {
		st.Installed = true
		st.UpToDate = sha256Hex(b) == sha256Hex(helperBin)
		st.Passwordless = sudoWorks()
	} else if _, err := os.Stat(helperPath); err == nil {
		// ada tapi tidak terbaca: anggap terpasang, versinya tidak bisa dibandingkan
		st.Installed = true
		st.Passwordless = sudoWorks()
	}
	st.Ready = st.Installed && st.UpToDate && st.Passwordless
	return st
}

// macOS melindungi ~/Documents dkk. lewat TCC: proses root dari dialog sistem tidak
// boleh membacanya. Helper dikeluarkan dulu ke folder 0700 baru di /tmp oleh proses
// aplikasi, baru dari situ dipasang oleh root.
func stageHelper() (dir, staged string, err error) {
	if len(helperBin) == 0 {
		return "", "", errors.New("Helper tunnelku-core tidak ada di dalam aplikasi ini.")
	}
	dir, err = os.MkdirTemp("/tmp", "tunnelku-")
	if err != nil {
		return "", "", err
	}
	staged = filepath.Join(dir, "tunnelku-core")
	if err = os.WriteFile(staged, helperBin, 0o755); err != nil {
		os.RemoveAll(dir)
		return "", "", err
	}
	return dir, staged, nil
}

func installScript(src, removeDir string) (string, error) {
	if strings.Contains(src, "'") {
		return "", fmt.Errorf("Path helper mengandung tanda kutip: %s", src)
	}
	u, err := currentUser()
	if err != nil {
		return "", err
	}
	rule := fmt.Sprintf("%s ALL=(root) NOPASSWD: %s", u, helperPath)
	lines := []string{
		fmt.Sprintf("[ -d '%s' ] || install -d -o root -g wheel -m 755 '%s'", helperDir, helperDir),
		fmt.Sprintf("install -o root -g wheel -m 755 '%s' '%s'", src, helperPath),
		fmt.Sprintf("xattr -d com.apple.quarantine '%s' 2>/dev/null || true", helperPath),
		// sudoers yang rusak bikin sudo tidak bisa dipakai sama sekali: cek visudo dulu.
		`TMP="$(mktemp /tmp/tunnelku-sudoers.XXXXXX)"`,
		`trap 'rm -f "$TMP"' EXIT`,
		fmt.Sprintf(`printf '%%s\n' '%s' > "$TMP"`, rule),
		`visudo -cf "$TMP" >/dev/null`,
		fmt.Sprintf(`install -o root -g wheel -m 440 "$TMP" '%s'`, sudoersPath),
		`rm -f "$TMP"`,
	}
	if removeDir != "" {
		lines = append(lines, fmt.Sprintf("rm -rf '%s'", removeDir))
	}
	lines = append(lines, "echo terpasang")
	return strings.Join(lines, "\n"), nil
}

func privInstall(log *Logger) (PrivStatus, error) {
	dir, staged, err := stageHelper()
	if err != nil {
		return PrivStatus{}, err
	}
	defer os.RemoveAll(dir)
	script, err := installScript(staged, "")
	if err != nil {
		return PrivStatus{}, err
	}
	if _, err := runElevated(script, "TunnelKu ingin memasang izin sistem sekali saja, supaya nyala/mati tidak minta password lagi."); err != nil {
		return PrivStatus{}, err
	}
	log.Log("Izin sistem terpasang: helper di %s, aturan sudo di %s.", helperPath, sudoersPath)
	if !sudoWorks() {
		return PrivStatus{}, errors.New("Aturan sudo terpasang tapi belum berfungsi. Coba tutup lalu buka lagi TunnelKu.")
	}
	log.Log("Mulai sekarang nyala/mati tidak minta password lagi.")
	return privStatus(), nil
}

func privUninstall(log *Logger) (PrivStatus, error) {
	if _, err := runElevated(fmt.Sprintf("rm -f '%s' '%s'", sudoersPath, helperPath), "TunnelKu ingin mencopot izin sistem."); err != nil {
		return PrivStatus{}, err
	}
	log.Log("Izin sistem dicopot. Nyala/mati akan minta password lagi.")
	return privStatus(), nil
}

// Perintah untuk ditempel di Terminal. Salinan helper sengaja tidak dihapus di sini:
// perintahnya baru dijalankan nanti, skripnya sendiri yang membersihkan foldernya.
func privManualCommand() (string, error) {
	dir, staged, err := stageHelper()
	if err != nil {
		return "", err
	}
	script, err := installScript(staged, dir)
	if err != nil {
		return "", err
	}
	return "sudo bash -c " + shQuote(script), nil
}

func spawnHelper(args ...string) *exec.Cmd {
	return exec.Command("sudo", append([]string{"-n", helperPath}, args...)...)
}

// Bongkar sisa pengaturan jaringan sesi sebelumnya lewat helper (mode --cleanup).
// Tanpa izin sistem, jatuh ke dialog password.
func privCleanup(state map[string]any, log *Logger) error {
	if sudoWorks() {
		c := spawnHelper("--cleanup")
		stdin, _ := c.StdinPipe()
		out, _ := c.StdoutPipe()
		if err := c.Start(); err != nil {
			return err
		}
		b, _ := json.Marshal(state)
		_, _ = stdin.Write(append(b, '\n'))
		stdin.Close()
		go readJSONLines(out, func(ev map[string]any) {
			if ev["type"] == "log" && log != nil {
				log.Log("%v", ev["msg"])
			}
		}, nil)
		if err := c.Wait(); err != nil {
			return fmt.Errorf("pembersihan gagal (%v)", err)
		}
		return nil
	}
	var lines []string
	if iface, _ := state["iface"].(string); iface != "" && reIfaceName.MatchString(iface) {
		lines = append(lines,
			fmt.Sprintf("route delete -net 0.0.0.0/1 -interface %s 2>/dev/null || true", iface),
			fmt.Sprintf("route delete -net 128.0.0.0/1 -interface %s 2>/dev/null || true", iface))
	}
	if svc, _ := state["networkService"].(string); svc != "" && !strings.ContainsAny(svc, `"$`+"`\\") {
		lines = append(lines, fmt.Sprintf(`networksetup -setdnsservers "%s" Empty 2>/dev/null || true`, svc))
	}
	if pid, ok := state["pid"].(float64); ok && pid > 0 {
		lines = append(lines, fmt.Sprintf("kill -TERM %d 2>/dev/null || true", int(pid)))
	}
	if len(lines) == 0 {
		lines = []string{"true"}
	}
	_, err := runElevated(strings.Join(lines, "\n"), "TunnelKu ingin membersihkan sisa pengaturan jaringan.")
	return err
}

var reIfaceName = regexp.MustCompile(`^utun\d+$`)
