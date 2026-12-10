package main

import (
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
)

// emitQueue: jumlah event yang boleh menunggu ditulis ke stdout.
const emitQueue = 512

// newAsyncEmitter menulis event ke w dari satu goroutine sendiri, supaya
// goroutine jaringan (penyalur TCP, DNS, loop status) tidak pernah tertahan
// menunggu aplikasi membaca stdout.
//
// Dulu emit menulis langsung ke stdout. Di Windows pipa anonim antar proses
// kecil, dan aplikasi (WebView2) bisa lambat menelan banyak baris log; begitu
// pipa penuh, setiap goroutine yang memanggil emit ikut berhenti - termasuk
// penyalur koneksi - dan seluruh tunnel macet.
//
// Event "log" dibuang kalau antrean penuh (jumlahnya dilaporkan begitu antrean
// longgar lagi). Event lain (ready, status, fatal, stopped) tetap menunggu
// tempat karena aplikasi bergantung padanya.
//
// flush menunggu semua event terkirim; panggil sebelum proses keluar.
func newAsyncEmitter(w io.Writer) (emit Emitter, flush func()) {
	q := make(chan Event, emitQueue)
	done := make(chan struct{})
	var dropped atomic.Int64
	go func() {
		defer close(done)
		enc := json.NewEncoder(w)
		for e := range q {
			if n := dropped.Swap(0); n > 0 {
				_ = enc.Encode(Event{Type: "log", Level: "warn", Msg: droppedMsg(n)})
			}
			_ = enc.Encode(e)
		}
	}()

	var mu sync.RWMutex // melindungi q dari close saat emit masih berjalan
	closed := false
	emit = func(e Event) {
		mu.RLock()
		defer mu.RUnlock()
		if closed {
			return
		}
		if e.Type == "log" {
			select {
			case q <- e:
			default:
				dropped.Add(1)
			}
			return
		}
		q <- e
	}
	var once sync.Once
	flush = func() {
		once.Do(func() {
			mu.Lock()
			closed = true
			close(q)
			mu.Unlock()
			<-done
		})
	}
	return emit, flush
}

func droppedMsg(n int64) string {
	return fmt.Sprintf("log helper terlalu ramai: %d baris dibuang", n)
}
