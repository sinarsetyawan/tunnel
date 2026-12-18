package main

// Mempercepat DNS lewat VPS, di luar cache (dnscache.go):
//
//   - Koneksi DNS-over-TCP dipakai ulang (RFC 7766). Kueri pada koneksi baru butuh
//     CONNECT SOCKS dulu (satu RTT ke VPS) sebelum kuerinya sendiri; pada koneksi
//     yang masih terbuka tinggal satu RTT.
//   - Kueri yang sama persis dan sedang ditanyakan tidak dikirim dua kali; yang
//     datang belakangan menunggu jawaban yang pertama.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	dnsIdleMax = 4                // koneksi menganggur per resolver
	dnsIdleAge = 10 * time.Second // resolver publik menutup koneksi TCP yang lama diam
	// Batas untuk koneksi yang dipakai ulang. Lebih pendek dari dnsTimeout: kalau
	// koneksinya ternyata mati, segera ulang dengan koneksi baru.
	dnsReuseTimeout = 3 * time.Second
)

type idleDNSConn struct {
	c  net.Conn
	at time.Time
}

// dnsConns: koneksi DNS-over-TCP yang menganggur, per resolver. Nilai nol siap pakai.
type dnsConns struct {
	mu   sync.Mutex
	idle map[netip.AddrPort][]idleDNSConn
}

func (p *dnsConns) get(r netip.AddrPort) net.Conn {
	for {
		p.mu.Lock()
		l := p.idle[r]
		if len(l) == 0 {
			p.mu.Unlock()
			return nil
		}
		w := l[len(l)-1] // yang terbaru: paling kecil kemungkinannya sudah ditutup
		p.idle[r] = l[:len(l)-1]
		p.mu.Unlock()
		if time.Since(w.at) <= dnsIdleAge && alive(w.c) {
			return w.c
		}
		w.c.Close()
	}
}

func (p *dnsConns) put(r netip.AddrPort, c net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.idle == nil {
		p.idle = map[netip.AddrPort][]idleDNSConn{}
	}
	if len(p.idle[r]) >= dnsIdleMax {
		c.Close()
		return
	}
	p.idle[r] = append(p.idle[r], idleDNSConn{c, time.Now()})
}

// dnsRoundTrip: satu kueri + jawaban pada koneksi TCP (panjang 2 byte di depan).
func dnsRoundTrip(c net.Conn, query []byte, timeout time.Duration) ([]byte, error) {
	if len(query) < 2 {
		return nil, errors.New("kueri DNS terlalu pendek")
	}
	if err := c.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	msg := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(msg, uint16(len(query)))
	copy(msg[2:], query)
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n < 2 || n > maxDNSResponse {
		return nil, fmt.Errorf("panjang jawaban DNS tidak masuk akal: %d", n)
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, err
	}
	// Koneksi dipakai satu kueri sekali jalan, jadi jawabannya harus milik kueri ini.
	if resp[0] != query[0] || resp[1] != query[1] {
		return nil, errors.New("ID jawaban DNS tidak cocok dengan kueri")
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return resp, nil
}

// dnsFlight: satu kueri ke VPS yang sedang berjalan (lihat dnsShared).
type dnsFlight struct {
	done chan struct{}
	resp []byte
	err  error
}

type dnsFlights struct {
	mu sync.Mutex
	m  map[string]*dnsFlight
}

// dnsShared menjalankan fn sekali untuk semua kueri dengan pertanyaan yang sama
// yang datang bersamaan; tiap pemanggil mendapat jawaban dengan ID kuerinya sendiri.
func (f *dnsFlights) do(query []byte, fn func([]byte) ([]byte, error)) ([]byte, error) {
	key := dnsCacheKey(query)
	if key == "" {
		return fn(query)
	}
	f.mu.Lock()
	if f.m == nil {
		f.m = map[string]*dnsFlight{}
	}
	if fl, ok := f.m[key]; ok {
		f.mu.Unlock()
		<-fl.done
		if fl.err != nil {
			return nil, fl.err
		}
		out := append([]byte(nil), fl.resp...)
		out[0], out[1] = query[0], query[1]
		return out, nil
	}
	fl := &dnsFlight{done: make(chan struct{})}
	f.m[key] = fl
	f.mu.Unlock()

	fl.resp, fl.err = fn(query)
	f.mu.Lock()
	delete(f.m, key)
	f.mu.Unlock()
	close(fl.done)
	return fl.resp, fl.err
}
