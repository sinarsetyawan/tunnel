package main

// Hak admin di Windows. Membuat adapter Wintun dan mengubah rute/DNS wajib
// sebagai administrator; aplikasi ini memintanya lewat manifest (UAC sekali tiap
// aplikasi dibuka), jadi helper yang dijalankannya ikut punya hak admin.
//
// Helper + wintun.dll ditanam di exe ini dan dikeluarkan ke
// C:\Program Files\TunnelKu, folder yang hanya bisa ditulis administrator - kalau
// ditaruh di folder pengguna, program lain bisa menukarnya lalu ikut dijalankan
// dengan hak admin.

import (
	"bytes"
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

	"golang.org/x/sys/windows"
)

//go:embed assets/helper/tunnelku-core.exe
var helperBin []byte

//go:embed assets/helper/wintun.dll
var wintunDLL []byte

func programFiles() string {
	if p := os.Getenv("ProgramW6432"); p != "" {
		return p
	}
	if p := os.Getenv("ProgramFiles"); p != "" {
		return p
	}
	return `C:\Program Files`
}

var (
	helperDir  = filepath.Join(programFiles(), "TunnelKu")
	helperPath = filepath.Join(helperDir, "tunnelku-core.exe")
	wintunPath = filepath.Join(helperDir, "wintun.dll")
)

func sha256Hex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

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

func sameFile(path string, want []byte) bool {
	b, err := os.ReadFile(path)
	return err == nil && bytes.Equal(b, want)
}

func privStatus() PrivStatus {
	st := PrivStatus{HelperFound: len(helperBin) > 0 && len(wintunDLL) > 0, Helper: helperPath, Sudoers: "UAC (TunnelKu berjalan sebagai administrator)"}
	if u, err := user.Current(); err == nil {
		st.User = u.Username
	}
	_, err := os.Stat(helperPath)
	st.Installed = err == nil
	st.UpToDate = sameFile(helperPath, helperBin) && sameFile(wintunPath, wintunDLL)
	st.Passwordless = isElevated()
	// Helper yang belum ada / versi lama dipasang otomatis saat VPN dinyalakan.
	st.Ready = st.HelperFound && st.Passwordless
	return st
}

// ensureHelper menyalin helper + wintun.dll kalau belum ada atau berbeda.
func ensureHelper() error {
	if !isElevated() {
		return errors.New(privHintMissing)
	}
	if len(helperBin) == 0 || len(wintunDLL) == 0 {
		return errors.New("Helper tunnelku-core tidak ada di dalam aplikasi ini.")
	}
	if err := os.MkdirAll(helperDir, 0o755); err != nil {
		return fmt.Errorf("Tidak bisa membuat %s: %v", helperDir, err)
	}
	for _, f := range []struct {
		path string
		data []byte
	}{{wintunPath, wintunDLL}, {helperPath, helperBin}} {
		if sameFile(f.path, f.data) {
			continue
		}
		tmp := f.path + ".new"
		if err := os.WriteFile(tmp, f.data, 0o755); err != nil {
			return fmt.Errorf("Tidak bisa menulis %s: %v", f.path, err)
		}
		if err := os.Rename(tmp, f.path); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("Tidak bisa mengganti %s (masih dipakai?): %v", f.path, err)
		}
	}
	return nil
}

func privInstall(log *Logger) (PrivStatus, error) {
	if err := ensureHelper(); err != nil {
		return PrivStatus{}, err
	}
	log.Log("Helper terpasang di %s.", helperDir)
	return privStatus(), nil
}

func privUninstall(log *Logger) (PrivStatus, error) {
	if !isElevated() {
		return PrivStatus{}, errors.New(privHintMissing)
	}
	if err := os.RemoveAll(helperDir); err != nil {
		return PrivStatus{}, err
	}
	log.Log("Helper dihapus dari %s.", helperDir)
	return privStatus(), nil
}

func privManualCommand() (string, error) {
	return "", errors.New("Di Windows tidak perlu perintah manual: cukup jalankan TunnelKu sebagai administrator.")
}

func spawnHelper(args ...string) *exec.Cmd {
	if err := ensureHelper(); err != nil {
		// Start() akan gagal dengan pesan yang jelas: berkasnya tidak ada.
		return newCmd(helperPath, args...)
	}
	return newCmd(helperPath, args...)
}

// Bongkar sisa sesi sebelumnya lewat helper (mode --cleanup).
func privCleanup(state map[string]any, log *Logger) error {
	if !isElevated() {
		return errors.New(privHintMissing)
	}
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
