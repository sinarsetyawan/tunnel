package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Koneksi dari kolam sudah melewati salam: CONNECT langsung jalan, dan kolam
// terisi lagi sesudahnya.
func TestSocksPoolDipakaiDanDiisiUlang(t *testing.T) {
	echo := startEchoServer(t)
	proxy, dsts := startMockSocks(t, echo)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &socksDialer{proxy: proxy, timeout: 3 * time.Second}
	d.startPool(ctx, 2)
	waitPool(t, d, 2)

	c, err := d.DialAddrPort(netip.MustParseAddrPort("1.2.3.4:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := <-dsts; got != "1.2.3.4:80" {
		t.Fatalf("tujuan %s", got)
	}
	c.Write([]byte("halo"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "halo" {
		t.Fatalf("echo: %q %v", buf, err)
	}
	waitPool(t, d, 2)
}

// Kanal hangat yang mati (ssh tersambung ulang) tidak boleh menggagalkan koneksi.
func TestSocksPoolMatiJatuhKeKoneksiBaru(t *testing.T) {
	echo := startEchoServer(t)
	proxy, _ := startMockSocks(t, echo)
	d := &socksDialer{proxy: proxy, timeout: 3 * time.Second}
	a, b := net.Pipe()
	b.Close() // ujung proxy sudah tutup
	d.pool = make(chan warmConn, 1)
	d.pool <- warmConn{a, time.Now()}
	c, err := d.DialAddrPort(netip.MustParseAddrPort("1.2.3.4:80"))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// Penolakan dari proxy diteruskan apa adanya, tidak dicoba ulang.
func TestSocksPenolakanTidakDiulang(t *testing.T) {
	proxy, dsts := startMockSocks(t, "127.0.0.1:1") // tujuan pasti menolak
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &socksDialer{proxy: proxy, timeout: 3 * time.Second}
	d.startPool(ctx, 1)
	waitPool(t, d, 1)
	_, err := d.DialAddrPort(netip.MustParseAddrPort("1.2.3.4:80"))
	if _, ok := err.(*socksRefused); !ok {
		t.Fatalf("harus socksRefused, dapat %v", err)
	}
	<-dsts
	select {
	case got := <-dsts:
		t.Fatalf("dicoba ulang ke %s", got)
	case <-time.After(300 * time.Millisecond):
	}
}

func waitPool(t *testing.T, d *socksDialer, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for len(d.pool) < n {
		if time.Now().After(deadline) {
			t.Fatalf("kolam cuma %d dari %d", len(d.pool), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func dnsMsg(t *testing.T, id uint16, name string, typ dnsmessage.Type, rcode dnsmessage.RCode, ttls ...uint32) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: len(ttls) > 0 || rcode != 0, RCode: rcode})
	b.EnableCompression()
	b.StartQuestions()
	n := dnsmessage.MustNewName(name)
	b.Question(dnsmessage.Question{Name: n, Type: typ, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	for _, ttl := range ttls {
		b.AResource(dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: ttl}, dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}})
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDNSCache(t *testing.T) {
	now := time.Unix(1000, 0)
	c := newDNSCache()
	c.now = func() time.Time { return now }

	q1 := dnsMsg(t, 1, "Contoh.COM.", dnsmessage.TypeA, 0)
	c.put(q1, dnsMsg(t, 1, "contoh.com.", dnsmessage.TypeA, 0, 300, 60))

	q2 := dnsMsg(t, 0xBEEF, "contoh.com.", dnsmessage.TypeA, 0)
	got := c.get(q2)
	if got == nil || got[0] != 0xBE || got[1] != 0xEF {
		t.Fatalf("harus kena cache dengan ID kueri baru: %x", got)
	}
	if c.get(dnsMsg(t, 3, "contoh.com.", dnsmessage.TypeAAAA, 0)) != nil {
		t.Fatal("tipe lain tidak boleh kena")
	}
	now = now.Add(61 * time.Second) // TTL terkecil 60 detik
	if c.get(q2) != nil {
		t.Fatal("harus kedaluwarsa")
	}

	// SERVFAIL tidak disimpan; NXDOMAIN disimpan sebentar.
	q3 := dnsMsg(t, 4, "rusak.com.", dnsmessage.TypeA, 0)
	c.put(q3, dnsMsg(t, 4, "rusak.com.", dnsmessage.TypeA, dnsmessage.RCodeServerFailure))
	if c.get(q3) != nil {
		t.Fatal("SERVFAIL tidak boleh di-cache")
	}
	q4 := dnsMsg(t, 5, "tidakada.com.", dnsmessage.TypeA, 0)
	c.put(q4, dnsMsg(t, 5, "tidakada.com.", dnsmessage.TypeA, dnsmessage.RCodeNameError))
	if c.get(q4) == nil {
		t.Fatal("NXDOMAIN harus di-cache sebentar")
	}
	now = now.Add(dnsNegativeTTL)
	if c.get(q4) != nil {
		t.Fatal("NXDOMAIN harus kedaluwarsa")
	}
}
