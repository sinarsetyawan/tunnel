package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
)

var version = "1.0.0"

// Cara pakai (dipanggil oleh TunnelKu):
//   - baris pertama stdin  = konfigurasi JSON (lihat Config)
//   - stdout               = event JSON per baris (log, ready, status, fatal, stopped)
//   - stdin ditutup / {"cmd":"stop"} / SIGTERM = tunnel berhenti
//
// Kunci privat dikirim lewat stdin, bukan argumen, supaya tidak terlihat di `ps`.
func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "-v") {
		fmt.Println("tunnelku-core", version)
		return
	}

	var mu sync.Mutex
	enc := json.NewEncoder(os.Stdout)
	emit := func(e Event) {
		mu.Lock()
		defer mu.Unlock()
		enc.Encode(e)
	}

	// Membongkar sisa pengaturan jaringan dari sesi yang tidak berhenti rapi
	// (aplikasi di-force quit). Keadaannya dibaca dari stdin seperti konfigurasi
	// biasa, supaya tidak ada yang perlu dititipkan lewat argumen.
	if len(os.Args) > 1 && os.Args[1] == "--cleanup" {
		var st CleanupState
		if line, err := bufio.NewReader(os.Stdin).ReadString('\n'); err == nil || strings.TrimSpace(line) != "" {
			json.Unmarshal([]byte(line), &st)
		}
		CleanupTunSocks(st, emit)
		emit(Event{Type: "stopped"})
		return
	}

	in := bufio.NewReader(os.Stdin)
	line, err := in.ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		emit(Event{Type: "fatal", Msg: "konfigurasi tidak diterima di stdin"})
		os.Exit(2)
	}
	var cfg Config
	if err := json.Unmarshal([]byte(line), &cfg); err != nil {
		emit(Event{Type: "fatal", Msg: "konfigurasi JSON tidak valid: " + err.Error()})
		os.Exit(2)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()

	// Berhenti saat aplikasi menutup stdin (termasuk kalau aplikasi crash). Mode
	// tunsocks dijalankan lewat `sudo` dengan pipa hidup ke proses Electron, jadi
	// EOF di situ memang berarti "berhenti" dan diminta lewat stdinControl. Mode
	// full-tunnel (kalau dijalankan dengan stdin dari FILE) tidak: di sana EOF cuma
	// berarti konfigurasi sudah habis dibaca, dan berhentinya lewat SIGTERM.
	if cfg.StdinControl || (!cfg.FullTunnel && !cfg.TunSocks) {
		go func() {
			sc := bufio.NewScanner(in)
			for sc.Scan() {
				var cmd struct {
					Cmd string `json:"cmd"`
				}
				if json.Unmarshal(sc.Bytes(), &cmd) == nil && cmd.Cmd == "stop" {
					break
				}
			}
			cancel()
		}()
	}

	runner := Run
	switch {
	case cfg.TunSocks:
		runner = RunTunSocks
	case cfg.FullTunnel:
		runner = RunFullTunnel
	}
	if err := runner(ctx, cfg, emit); err != nil {
		emit(Event{Type: "fatal", Msg: err.Error()})
		os.Exit(1)
	}
	emit(Event{Type: "stopped"})
}
