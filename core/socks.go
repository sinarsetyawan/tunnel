package main

// Klien SOCKS5 minimal (RFC 1928, tanpa autentikasi) untuk menyalurkan koneksi
// lewat proxy SOCKS yang dibuka SSH ke VPS. Sengaja ditulis sendiri, bukan pakai
// pustaka luar, karena yang dibutuhkan cuma perintah CONNECT.

import (
	"context"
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
	socksVersion   = 0x05
	socksNoAuth    = 0x00
	socksConnect   = 0x01
	socksIPv4      = 0x01
	socksDomain    = 0x03
	socksIPv6      = 0x04
	socksSucceeded = 0x00
)

// Pesan kegagalan SOCKS yang bisa dibaca manusia, supaya log tidak cuma berisi angka.
var socksErrText = map[byte]string{
	0x01: "kegagalan umum di server SOCKS",
	0x02: "koneksi tidak diizinkan aturan",
	0x03: "jaringan tujuan tidak terjangkau",
	0x04: "host tujuan tidak terjangkau",
	0x05: "koneksi ditolak tujuan",
	0x06: "TTL habis",
	0x07: "perintah tidak didukung",
	0x08: "jenis alamat tidak didukung",
}

type socksDialer struct {
	proxy   string        // "127.0.0.1:1080"
	timeout time.Duration // batas waktu untuk menyambung + negosiasi

	// Kolam koneksi "hangat" (lihat startPool). nil = tanpa kolam.
	pool chan warmConn
	// Satu token = satu tempat kosong di kolam. Pengisi mengambil token sebelum
	// salam, jadi isi kolam + salam yang sedang berjalan tidak pernah melebihi cap.
	slots chan struct{}
}

// Koneksi ke proxy yang salam SOCKS-nya sudah selesai, tinggal CONNECT.
type warmConn struct {
	c  net.Conn
	at time.Time
}

const (
	// Koneksi hangat yang terlalu lama menganggur dibuang: ssh bisa sudah
	// tersambung ulang sehingga kanal lamanya mati.
	warmMaxAge       = 45 * time.Second
	warmMaxRetryWait = 10 * time.Second
	// Pengisi kolam yang bekerja bersamaan. Satu pengisi butuh dua RTT ke VPS per
	// koneksi; setelah halaman web membuka puluhan koneksi sekaligus, kolam harus
	// cepat penuh lagi untuk gelombang berikutnya.
	warmFillers = 4
)

// Kenapa kolam: tiap koneksi baru lewat `ssh -L` + microsocks butuh tiga kali
// bolak-balik ke VPS sebelum data aplikasi boleh lewat - membuka kanal SSH, salam
// SOCKS, lalu CONNECT. Dengan VPS yang jauh (RTT 200-350 ms) itu hampir 1 detik
// per koneksi. Dua yang pertama tidak bergantung pada tujuan, jadi bisa dikerjakan
// lebih dulu di latar belakang; saat koneksi sungguhan datang tinggal CONNECT.
//
// Tidak memakai pipelining (salam + CONNECT dikirim sekaligus) karena microsocks
// memproses satu recv() per tahap: byte CONNECT yang ikut di recv salam terbuang.
func (d *socksDialer) startPool(ctx context.Context, size int) {
	if size <= 0 {
		return
	}
	d.pool = make(chan warmConn, size)
	d.slots = make(chan struct{}, size)
	for i := 0; i < size; i++ {
		d.slots <- struct{}{}
	}
	var wg sync.WaitGroup
	for i := 0; i < min(size, warmFillers); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.fill(ctx)
		}()
	}
	go func() {
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				d.evictStale()
			case <-ctx.Done():
				wg.Wait() // pengisi tidak lagi menaruh koneksi baru
				for {
					select {
					case w := <-d.pool:
						w.c.Close()
					default:
						return
					}
				}
			}
		}
	}()
}

// fill: satu pengisi kolam. Menunggu tempat kosong, lalu menyiapkan satu koneksi.
func (d *socksDialer) fill(ctx context.Context) {
	wait := time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.slots:
		}
		c, err := d.greet()
		if err != nil {
			d.freeSlot()
			// Jalur sedang bermasalah: jangan memburu proxy terus-menerus.
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			if wait *= 2; wait > warmMaxRetryWait {
				wait = warmMaxRetryWait
			}
			continue
		}
		wait = time.Second
		d.pool <- warmConn{c, time.Now()} // tidak pernah tertahan: tempatnya sudah dipesan
	}
}

// freeSlot: satu koneksi keluar dari kolam (dipakai atau dibuang), pengisi boleh
// menyiapkan penggantinya.
func (d *socksDialer) freeSlot() {
	select {
	case d.slots <- struct{}{}:
	default: // kolam tanpa pengisi (tes)
	}
}

// evictStale membuang koneksi hangat yang terlalu tua; kolam diisi lagi sesudahnya.
func (d *socksDialer) evictStale() {
	for i := len(d.pool); i > 0; i-- {
		select {
		case w := <-d.pool:
			if time.Since(w.at) > warmMaxAge || !alive(w.c) {
				w.c.Close()
				d.freeSlot()
			} else {
				d.pool <- w
			}
		default:
			return
		}
	}
}

// takeWarm mengambil koneksi hangat yang masih hidup, atau nil.
func (d *socksDialer) takeWarm() net.Conn {
	if d.pool == nil {
		return nil
	}
	for {
		select {
		case w := <-d.pool:
			d.freeSlot()
			if time.Since(w.at) <= warmMaxAge && alive(w.c) {
				return w.c
			}
			w.c.Close()
		default:
			return nil
		}
	}
}

// alive: koneksi yang sudah ditutup ujung sana langsung memberi EOF; yang masih
// hidup cuma kehabisan waktu menunggu (proxy belum mengirim apa pun).
func alive(c net.Conn) bool {
	if err := c.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
		return false
	}
	var b [1]byte
	_, err := c.Read(b[:])
	c.SetReadDeadline(time.Time{})
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// socksRefused: proxy menjawab tapi menolak tujuan - bukan masalah jalur, jadi
// tidak perlu dicoba ulang dengan koneksi lain.
type socksRefused struct{ msg string }

func (e *socksRefused) Error() string { return e.msg }

// DialAddrPort menyambung ke alamat IP:port tujuan lewat proxy SOCKS5.
func (d *socksDialer) DialAddrPort(dst netip.AddrPort) (net.Conn, error) {
	addr := dst.Addr().Unmap()
	var atyp byte
	var raw []byte
	if addr.Is4() {
		atyp = socksIPv4
		b := addr.As4()
		raw = b[:]
	} else {
		atyp = socksIPv6
		b := addr.As16()
		raw = b[:]
	}
	return d.dial(atyp, raw, dst.Port(), dst.String())
}

// DialHostPort dipakai saat tujuannya berupa nama (biar DNS diselesaikan di VPS).
func (d *socksDialer) DialHostPort(host string, port uint16) (net.Conn, error) {
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("nama host tidak valid: %q", host)
	}
	return d.dial(socksDomain, append([]byte{byte(len(host))}, host...), port, fmt.Sprintf("%s:%d", host, port))
}

func (d *socksDialer) limit() time.Duration {
	if d.timeout <= 0 {
		return 10 * time.Second
	}
	return d.timeout
}

func (d *socksDialer) dial(atyp byte, addrBytes []byte, port uint16, label string) (net.Conn, error) {
	req := make([]byte, 0, 4+len(addrBytes)+2)
	req = append(req, socksVersion, socksConnect, 0x00, atyp)
	req = append(req, addrBytes...)
	req = binary.BigEndian.AppendUint16(req, port)

	if c := d.takeWarm(); c != nil {
		conn, err := d.connect(c, req, label)
		var refused *socksRefused
		if err == nil || errors.As(err, &refused) {
			return conn, err
		}
		// Kanal hangat ternyata mati (mis. ssh baru tersambung ulang): coba sekali
		// lagi dengan koneksi baru.
	}
	c, err := d.greet()
	if err != nil {
		return nil, err
	}
	return d.connect(c, req, label)
}

// greet membuka koneksi ke proxy dan menyelesaikan salam SOCKS (tanpa autentikasi).
func (d *socksDialer) greet() (net.Conn, error) {
	timeout := d.limit()
	c, err := net.DialTimeout("tcp", d.proxy, timeout)
	if err != nil {
		return nil, fmt.Errorf("tidak bisa menghubungi proxy SOCKS %s: %w", d.proxy, err)
	}
	if err := c.SetDeadline(time.Now().Add(timeout)); err != nil {
		c.Close()
		return nil, err
	}
	// Salam pembuka: versi 5, 1 metode, tanpa autentikasi
	if _, err := c.Write([]byte{socksVersion, 0x01, socksNoAuth}); err != nil {
		c.Close()
		return nil, fmt.Errorf("gagal mengirim salam SOCKS: %w", err)
	}
	var hello [2]byte
	if _, err := io.ReadFull(c, hello[:]); err != nil {
		c.Close()
		return nil, fmt.Errorf("proxy SOCKS tidak menjawab salam: %w", err)
	}
	if hello[0] != socksVersion || hello[1] != socksNoAuth {
		c.Close()
		return nil, fmt.Errorf("proxy SOCKS menolak metode tanpa-autentikasi (balasan %02x %02x)", hello[0], hello[1])
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

// connect mengirim CONNECT lewat koneksi yang salamnya sudah selesai.
func (d *socksDialer) connect(c net.Conn, req []byte, label string) (net.Conn, error) {
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	if err := c.SetDeadline(time.Now().Add(d.limit())); err != nil {
		return nil, err
	}
	if _, err := c.Write(req); err != nil {
		return nil, fmt.Errorf("gagal mengirim CONNECT ke %s: %w", label, err)
	}

	var rep [4]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return nil, fmt.Errorf("tidak ada balasan CONNECT untuk %s: %w", label, err)
	}
	if rep[0] != socksVersion {
		return nil, fmt.Errorf("balasan SOCKS bukan versi 5 (%02x)", rep[0])
	}
	if rep[1] != socksSucceeded {
		msg := socksErrText[rep[1]]
		if msg == "" {
			msg = fmt.Sprintf("kode %02x", rep[1])
		}
		return nil, &socksRefused{fmt.Sprintf("SOCKS menolak koneksi ke %s: %s", label, msg)}
	}
	// Buang BND.ADDR + BND.PORT yang menyertai balasan
	var skip int
	switch rep[3] {
	case socksIPv4:
		skip = 4
	case socksIPv6:
		skip = 16
	case socksDomain:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return nil, err
		}
		skip = int(l[0])
	default:
		return nil, fmt.Errorf("jenis alamat balasan SOCKS tidak dikenal: %02x", rep[3])
	}
	if _, err := io.CopyN(io.Discard, c, int64(skip)+2); err != nil {
		return nil, fmt.Errorf("balasan SOCKS terpotong: %w", err)
	}

	// Lepas deadline: mulai sekarang koneksi dipakai normal tanpa batas waktu
	if err := c.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	ok = true
	return c, nil
}

// Probe memastikan jalur SOCKS benar-benar melayani ujung ke ujung: salam dijawab
// DAN permintaan CONNECT berhasil tersambung ke tujuan.
//
// Cek "bisa TCP connect ke port proxy" saja tidak cukup untuk menilai tunnel hidup:
// listener milik `ssh -L` tetap menerima koneksi selama proses ssh ada, walau jalur
// ke VPS di belakangnya sudah mampet total.
func (d *socksDialer) Probe(dst netip.AddrPort, timeout time.Duration) error {
	c, err := (&socksDialer{proxy: d.proxy, timeout: timeout}).DialAddrPort(dst)
	if err != nil {
		return err
	}
	return c.Close()
}
