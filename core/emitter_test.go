package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

func TestWarnLimitedCoalesces(t *testing.T) {
	var got []string
	ts := &tunSocksStack{emit: func(e Event) { got = append(got, e.Msg) }}
	for i := 0; i < 50; i++ {
		ts.warnLimited("dial-vps", "gagal %d", i)
	}
	ts.warnLimited("dns", "dns gagal")
	if len(got) != 2 {
		t.Fatalf("want 2 lines (one per key), got %d: %v", len(got), got)
	}
	// Setelah jeda lewat, baris berikutnya menyebut jumlah yang disembunyikan.
	ts.warnMu.Lock()
	ts.warnLast["dial-vps"] = time.Now().Add(-warnEvery)
	ts.warnMu.Unlock()
	ts.warnLimited("dial-vps", "gagal lagi")
	if last := got[len(got)-1]; !strings.Contains(last, "+49") {
		t.Fatalf("want suppressed count in %q", last)
	}
}

// Pembaca stdout yang macet tidak boleh menahan pemanggil emit untuk event log.
func TestAsyncEmitterDoesNotBlockOnLogs(t *testing.T) {
	pr, pw := io.Pipe() // tidak dibaca sampai akhir: penulisan pertama tertahan
	emit, flush := newAsyncEmitter(pw)
	done := make(chan struct{})
	go func() {
		for i := 0; i < emitQueue*4; i++ {
			emit(Event{Type: "log", Msg: "x"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("emit log tertahan oleh stdout yang macet")
	}
	var buf bytes.Buffer
	copied := make(chan struct{})
	go func() { io.Copy(&buf, pr); close(copied) }()
	emit(Event{Type: "stopped"})
	flush()
	pw.Close()
	<-copied
	if !strings.Contains(buf.String(), `"stopped"`) {
		t.Fatal("event non-log harus tetap terkirim")
	}
}
