package main

// Klien SOCKS5 minimal (RFC 1928, tanpa autentikasi) untuk menyalurkan koneksi
// lewat proxy SOCKS yang dibuka SSH ke VPS. Sengaja ditulis sendiri, bukan pakai
// pustaka luar, karena yang dibutuhkan cuma perintah CONNECT.

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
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
}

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

func (d *socksDialer) dial(atyp byte, addrBytes []byte, port uint16, label string) (net.Conn, error) {
	timeout := d.timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	c, err := net.DialTimeout("tcp", d.proxy, timeout)
	if err != nil {
		return nil, fmt.Errorf("tidak bisa menghubungi proxy SOCKS %s: %w", d.proxy, err)
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	if err := c.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}

	// Salam pembuka: versi 5, 1 metode, tanpa autentikasi
	if _, err := c.Write([]byte{socksVersion, 0x01, socksNoAuth}); err != nil {
		return nil, fmt.Errorf("gagal mengirim salam SOCKS: %w", err)
	}
	var hello [2]byte
	if _, err := io.ReadFull(c, hello[:]); err != nil {
		return nil, fmt.Errorf("proxy SOCKS tidak menjawab salam: %w", err)
	}
	if hello[0] != socksVersion || hello[1] != socksNoAuth {
		return nil, fmt.Errorf("proxy SOCKS menolak metode tanpa-autentikasi (balasan %02x %02x)", hello[0], hello[1])
	}

	// Permintaan CONNECT
	req := make([]byte, 0, 4+len(addrBytes)+2)
	req = append(req, socksVersion, socksConnect, 0x00, atyp)
	req = append(req, addrBytes...)
	req = binary.BigEndian.AppendUint16(req, port)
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
		return nil, fmt.Errorf("SOCKS menolak koneksi ke %s: %s", label, msg)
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
