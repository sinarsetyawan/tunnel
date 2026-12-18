package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Resolver DNS-over-TCP tiruan: menjawab semua kueri di satu koneksi (RFC 7766),
// menghitung koneksi dan kueri yang diterima.
type fakeTCPResolver struct {
	addr    string
	conns   atomic.Int32
	queries atomic.Int32
}

func startFakeTCPResolver(t *testing.T, delay time.Duration) *fakeTCPResolver {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	r := &fakeTCPResolver{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.conns.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				for {
					var l [2]byte
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(l[:]))
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					r.queries.Add(1)
					time.Sleep(delay)
					var p dnsmessage.Parser
					h, _ := p.Start(q)
					qs, _ := p.Question()
					resp := dnsMsgRaw(h.ID, qs.Name, qs.Type)
					out := binary.BigEndian.AppendUint16(nil, uint16(len(resp)))
					c.Write(append(out, resp...))
				}
			}(c)
		}
	}()
	return r
}

func dnsMsgRaw(id uint16, n dnsmessage.Name, typ dnsmessage.Type) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: n, Type: typ, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	b.AResource(dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}})
	out, _ := b.Finish()
	return out
}

func stackLewatResolver(t *testing.T, r *fakeTCPResolver) *tunSocksStack {
	proxy, _ := startMockSocks(t, r.addr)
	return &tunSocksStack{dialer: &socksDialer{proxy: proxy, timeout: 3 * time.Second}}
}

var resolverTes = netip.MustParseAddrPort("1.1.1.1:53")

// Kueri kedua memakai koneksi TCP yang sama: tanpa CONNECT SOCKS baru.
func TestDNSOverTCPDipakaiUlang(t *testing.T) {
	r := startFakeTCPResolver(t, 0)
	ts := stackLewatResolver(t, r)
	for i, name := range []string{"satu.com.", "dua.com.", "tiga.com."} {
		q := dnsMsg(t, uint16(10+i), name, dnsmessage.TypeA, 0)
		resp, err := ts.dnsOverTCP(q, resolverTes)
		if err != nil {
			t.Fatal(err)
		}
		if resp[0] != q[0] || resp[1] != q[1] {
			t.Fatalf("ID jawaban %x, mau %x", resp[:2], q[:2])
		}
	}
	if n := r.conns.Load(); n != 1 {
		t.Fatalf("koneksi ke resolver %d, mau 1", n)
	}
}

// Koneksi lama yang sudah ditutup resolver tidak boleh menggagalkan kueri.
func TestDNSOverTCPKoneksiLamaMati(t *testing.T) {
	r := startFakeTCPResolver(t, 0)
	ts := stackLewatResolver(t, r)
	a, b := net.Pipe()
	b.Close()
	ts.dnsConns.put(resolverTes, a)
	if _, err := ts.dnsOverTCP(dnsMsg(t, 7, "satu.com.", dnsmessage.TypeA, 0), resolverTes); err != nil {
		t.Fatal(err)
	}
}

// Kueri sama yang datang bersamaan cukup ditanyakan sekali; masing-masing tetap
// mendapat jawaban dengan ID-nya sendiri.
func TestDNSKueriSamaDigabung(t *testing.T) {
	r := startFakeTCPResolver(t, 200*time.Millisecond)
	ts := stackLewatResolver(t, r)
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			q := dnsMsg(t, id, "sama.com.", dnsmessage.TypeA, 0)
			resp, err := ts.dnsQuery(q, resolverTes)
			if err != nil {
				t.Error(err)
				return
			}
			if binary.BigEndian.Uint16(resp) != id {
				t.Errorf("ID jawaban %x, mau %x", resp[:2], id)
			}
		}(uint16(100 + i))
	}
	wg.Wait()
	if n := r.queries.Load(); n != 1 {
		t.Fatalf("resolver ditanya %d kali, mau 1", n)
	}
}

// Kolam terisi oleh beberapa pengisi sekaligus: dengan salam yang lambat, kolam
// besar tetap cepat penuh.
func TestSocksPoolDiisiParalel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				io.ReadFull(c, make([]byte, 3))
				time.Sleep(200 * time.Millisecond) // RTT ke VPS
				c.Write([]byte{socksVersion, socksNoAuth})
			}(c)
		}
	}()
	d := &socksDialer{proxy: ln.Addr().String(), timeout: 3 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := time.Now()
	d.startPool(ctx, 8)
	waitPool(t, d, 8)
	// Satu pengisi: 8 x 200 ms. Empat pengisi: sekitar 2 x 200 ms.
	if el := time.Since(start); el > time.Second {
		t.Fatalf("kolam penuh setelah %v; pengisian tidak paralel", el)
	}
}

func TestParseDHCPResolvers(t *testing.T) {
	out := `op = BOOTREPLY
yiaddr = 10.62.11.40
router (ip_mult): {10.62.11.1}
domain_name_server (ip_mult): {10.175.4.4, 10.175.4.5}
end (none):`
	got := parseDHCPResolvers(out)
	if len(got) != 2 || got[0].String() != "10.175.4.4" || got[1].String() != "10.175.4.5" {
		t.Fatalf("dapat %v", got)
	}
	if got := parseDHCPResolvers("router (ip_mult): {10.0.0.1}"); len(got) != 0 {
		t.Fatalf("tanpa DNS harus kosong, dapat %v", got)
	}
}

// Resolver jaringan asli yang sudah tidak ada (hotspot lama) tidak boleh membuat
// nama yang dikecualikan gagal terus: jatuh ke VPS.
func TestDNSBypassJatuhKeVPS(t *testing.T) {
	// Soket UDP yang tidak pernah menjawab = resolver hotspot yang sudah hilang.
	mati, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mati.Close()
	r := startFakeTCPResolver(t, 0)
	ts := stackLewatResolver(t, r)
	ts.bypassDomains = []string{"kantor.example.co.id"}
	ts.setDirect(netip.MustParseAddrPort(mati.LocalAddr().String()))

	q := dnsMsg(t, 42, "ib.kantor.example.co.id.", dnsmessage.TypeA, 0)
	start := time.Now()
	resp, err := ts.dnsQuery(q, resolverTes)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(resp) != 42 || r.queries.Load() != 1 {
		t.Fatalf("harus dijawab lewat VPS: id=%x kueri=%d", resp[:2], r.queries.Load())
	}
	if el := time.Since(start); el > dnsDirectTimeout+2*time.Second {
		t.Fatalf("terlalu lama: %v", el)
	}
}
