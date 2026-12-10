package main

// Log: ditampilkan di tab Log (event "log") dan disimpan di ~/.tunnelku/history.log.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	logKeep         = 2000
	logFileMaxBytes = 2 * 1024 * 1024
)

type Logger struct {
	mu    sync.Mutex
	lines []string
	emit  func(line string) // dipasang saat aplikasi start (runtime.EventsEmit)
	queue chan string       // baris yang menunggu dikirim ke UI (lihat Log)
}

func (l *Logger) Log(format string, a ...any) {
	msg := format
	if len(a) > 0 {
		msg = fmt.Sprintf(format, a...)
	}
	now := time.Now()
	line := now.Format("15.04.05") + "  " + msg // sama dengan toLocaleTimeString('id-ID')
	l.mu.Lock()
	l.lines = append(l.lines, line)
	if len(l.lines) > logKeep {
		l.lines = l.lines[len(l.lines)-logKeep:]
	}
	emit := l.emit
	if emit != nil && l.queue == nil {
		l.queue = make(chan string, 500)
		go func() {
			for s := range l.queue {
				emit(s)
			}
		}()
	}
	q := l.queue
	l.mu.Unlock()
	if q != nil {
		// Dikirim ke UI dari goroutine sendiri: di Windows EventsEmit menunggu
		// thread UI WebView2, dan kalau dipanggil langsung di sini pembaca stdout
		// helper ikut tertahan. Antrean penuh = UI tertinggal; barisnya tetap ada
		// di Lines() dan history.log, jadi aman dibuang dari tampilan langsung.
		select {
		case q <- line:
		default:
		}
	}
	appendLogFile(now.UTC().Format("2006-01-02T15:04:05.000Z") + "  " + msg)
}

func (l *Logger) Lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string{}, l.lines...) // jangan nil: tampilan memanggil logs.map()
}

// history log tidak kritis: gagal tulis diabaikan.
func appendLogFile(line string) {
	f := filepath.Join(configDir(), "history.log")
	_ = os.MkdirAll(configDir(), 0o700)
	fh, err := os.OpenFile(f, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	_, _ = fh.WriteString(line + "\n")
	fh.Close()
	if st, err := os.Stat(f); err == nil && st.Size() > logFileMaxBytes {
		if b, err := os.ReadFile(f); err == nil {
			ls := strings.Split(string(b), "\n")
			if len(ls) > logKeep {
				ls = ls[len(ls)-logKeep:]
			}
			_ = os.WriteFile(f, []byte(strings.Join(ls, "\n")), 0o644)
		}
	}
}
