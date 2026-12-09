package main

// Uji jalur data tun2socks tanpa hak admin dan tanpa interface utun sungguhan.
//
// Dua netstack disambungkan langsung lewat channel endpoint masing-masing:
//
//	stack "klien" (mewakili aplikasi di laptop)
//	      |  paket IP mentah
//	stack tun2socks (yang diuji)
//	      |  SOCKS5 CONNECT
//	server SOCKS tiruan -> server tujuan tiruan
//
// Dengan begitu seluruh rantai (netstack -> forwarder TCP -> klien SOCKS -> relay)
// benar-benar dijalankan, bukan disimulasikan.

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// --- server SOCKS5 tiruan -------------------------------------------------

// startMockSocks menjalankan server SOCKS5 yang menerima CONNECT lalu meneruskan
// ke target. Alamat yang diminta klien dicatat supaya bisa diperiksa di tes.
func startMockSocks(t *testing.T, target string) (addr string, gotDst <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks tiruan: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	dsts := make(chan string, 8)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// salam
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				nmethods := int(hdr[1])
				if _, err := io.ReadFull(c, make([]byte, nmethods)); err != nil {
					return
				}
				c.Write([]byte{0x05, 0x00})

				// permintaan CONNECT
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				var host string
				switch req[3] {
				case 0x01:
					b := make([]byte, 4)
					io.ReadFull(c, b)
					host = net.IP(b).String()
				case 0x04:
					b := make([]byte, 16)
					io.ReadFull(c, b)
					host = net.IP(b).String()
				case 0x03:
					l := make([]byte, 1)
					io.ReadFull(c, l)
					b := make([]byte, int(l[0]))
					io.ReadFull(c, b)
					host = string(b)
				default:
					return
				}
				pb := make([]byte, 2)
				io.ReadFull(c, pb)
				dsts <- fmt.Sprintf("%s:%d", host, binary.BigEndian.Uint16(pb))

				up, err := net.DialTimeout("tcp", target, 3*time.Second)
				if err != nil {
					c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				go io.Copy(up, c)
				io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().String(), dsts
}

// startEchoServer: server TCP yang memantulkan balik apa pun yang diterima.
func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); io.Copy(c, c) }(c)
		}
	}()
	return ln.Addr().String()
}

// --- perkabelan dua netstack ----------------------------------------------

// wireEndpoints menyambungkan dua channel endpoint: paket keluar dari yang satu
// disuntikkan sebagai paket masuk di yang lain, persis seperti kabel jaringan.
func wireEndpoints(ctx context.Context, a, b *channel.Endpoint) {
	pump := func(from, to *channel.Endpoint) {
		for ctx.Err() == nil {
			pb := from.ReadContext(ctx)
			if pb == nil {
				return
			}
			view := pb.ToView()
			data := append([]byte(nil), view.AsSlice()...)
			view.Release()
			pb.DecRef()
			if len(data) == 0 {
				continue
			}
			var proto tcpip.NetworkProtocolNumber
			switch data[0] >> 4 {
			case 4:
				proto = header.IPv4ProtocolNumber
			case 6:
				proto = header.IPv6ProtocolNumber
			default:
				continue
			}
			np := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
			to.InjectInbound(proto, np)
			np.DecRef()
		}
	}
	go pump(a, b)
	go pump(b, a)
}

// newClientStack membuat netstack sederhana dengan satu alamat, mewakili "laptop".
func newClientStack(t *testing.T, addr tcpip.Address, mtu uint32) (*stack.Stack, *channel.Endpoint) {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(1024, mtu, "")
	if err := s.CreateNIC(1, ep); err != nil {
		t.Fatalf("CreateNIC klien: %v", err)
	}
	pa := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: addr.WithPrefix(),
	}
	if err := s.AddProtocolAddress(1, pa, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress klien: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	return s, ep
}

// --- tes --------------------------------------------------------------------

// Membuktikan: koneksi TCP dari "laptop" ke alamat internet mana pun berhasil
// disalurkan lewat SOCKS ke tujuan, dan data mengalir dua arah dengan utuh.
func TestTunSocksTCPLewatSocks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echo := startEchoServer(t)
	socksAddr, gotDst := startMockSocks(t, echo)

	ts, err := newTunSocksStack(1400, &socksDialer{proxy: socksAddr, timeout: 5 * time.Second}, nil)
	if err != nil {
		t.Fatalf("newTunSocksStack: %v", err)
	}
	clientStack, clientEP := newClientStack(t, tcpip.AddrFrom4([4]byte{10, 9, 0, 2}), 1400)
	wireEndpoints(ctx, clientEP, ts.ep)

	// Alamat tujuan sengaja alamat publik acak: tidak ada yang mendengarkan di situ,
	// koneksi hanya bisa berhasil kalau benar-benar disalurkan lewat SOCKS.
	dst := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{93, 184, 216, 34}), Port: 80}
	dialCtx, dialCancel := context.WithTimeout(ctx, 10*time.Second)
	defer dialCancel()
	conn, err := gonet.DialContextTCP(dialCtx, clientStack, dst, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial lewat tun2socks gagal: %v", err)
	}
	defer conn.Close()

	select {
	case got := <-gotDst:
		if got != "93.184.216.34:80" {
			t.Fatalf("SOCKS diminta menyambung ke %q, seharusnya 93.184.216.34:80", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("permintaan CONNECT tidak pernah sampai ke server SOCKS")
	}

	want := []byte("halo lewat terowongan")
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := conn.Write(want); err != nil {
		t.Fatalf("tulis: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("baca balasan: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("data balik tidak sama: %q != %q", got, want)
	}
	if n := ts.opened.Load(); n != 1 {
		t.Fatalf("jumlah koneksi tercatat %d, seharusnya 1", n)
	}
}

// Membuktikan: kalau VPS/SOCKS menolak, aplikasi langsung dapat penolakan
// (bukan menggantung sampai timeout panjang).
func TestTunSocksTolakSaatSocksMati(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Port yang dijamin tidak ada yang mendengarkan
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	ln.Close()

	ts, err := newTunSocksStack(1400, &socksDialer{proxy: dead, timeout: 2 * time.Second}, nil)
	if err != nil {
		t.Fatalf("newTunSocksStack: %v", err)
	}
	clientStack, clientEP := newClientStack(t, tcpip.AddrFrom4([4]byte{10, 9, 0, 2}), 1400)
	wireEndpoints(ctx, clientEP, ts.ep)

	dst := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{93, 184, 216, 34}), Port: 80}
	dialCtx, dialCancel := context.WithTimeout(ctx, 8*time.Second)
	defer dialCancel()
	conn, err := gonet.DialContextTCP(dialCtx, clientStack, dst, ipv4.ProtocolNumber)
	if err == nil {
		conn.Close()
		t.Fatal("koneksi seharusnya ditolak karena SOCKS mati")
	}
	if ts.failed.Load() == 0 {
		t.Fatal("kegagalan tidak tercatat")
	}
}

// Membuktikan: kueri DNS (UDP 53) diterjemahkan jadi DNS-over-TCP lewat SOCKS,
// sehingga tetap jalan di jaringan yang memblokir UDP.
func TestTunSocksDNSLewatTCP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Resolver DNS-over-TCP tiruan: balas dengan ID kueri yang sama + penanda
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen resolver: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				resp := append([]byte(nil), q...)
				resp = append(resp, 0xAA, 0xBB) // penanda "ini jawaban"
				out := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(out, uint16(len(resp)))
				copy(out[2:], resp)
				c.Write(out)
			}(c)
		}
	}()

	socksAddr, _ := startMockSocks(t, ln.Addr().String())
	ts, err := newTunSocksStack(1400, &socksDialer{proxy: socksAddr, timeout: 5 * time.Second}, nil)
	if err != nil {
		t.Fatalf("newTunSocksStack: %v", err)
	}
	clientStack, clientEP := newClientStack(t, tcpip.AddrFrom4([4]byte{10, 9, 0, 2}), 1400)
	wireEndpoints(ctx, clientEP, ts.ep)

	// Kirim "kueri DNS" lewat UDP ke 1.1.1.1:53 dari dalam stack klien
	raddr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{1, 1, 1, 1}), Port: 53}
	uconn, err := gonet.DialUDP(clientStack, nil, &raddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer uconn.Close()

	query := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01}
	uconn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := uconn.Write(query); err != nil {
		t.Fatalf("kirim kueri DNS: %v", err)
	}
	buf := make([]byte, 512)
	n, err := uconn.Read(buf)
	if err != nil {
		t.Fatalf("tidak ada jawaban DNS: %v", err)
	}
	want := append(append([]byte(nil), query...), 0xAA, 0xBB)
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("jawaban DNS salah: %x != %x", buf[:n], want)
	}
}

// Membuktikan: alamat jaringan lokal dikenali dan tidak ikut dilewatkan ke VPS.
func TestIsLocalDest(t *testing.T) {
	lokal := []string{
		"10.175.10.61",   // kasus nyata pengguna: server di LAN kantor
		"10.62.11.1",     // gateway WiFi kantor
		"192.168.1.10",   // LAN rumahan
		"172.20.10.2",    // hotspot iPhone
		"172.16.0.1",     // batas bawah RFC1918
		"172.31.255.254", // batas atas RFC1918
		"127.0.0.1",      // loopback
		"169.254.1.1",    // link-local
		"100.64.0.1",     // CGNAT operator
		"100.127.255.255",
		"fd00::1", // ULA IPv6
		"::1",
	}
	for _, s := range lokal {
		if !isLocalDest(netip.MustParseAddr(s)) {
			t.Errorf("%s seharusnya dianggap jaringan lokal", s)
		}
	}

	publik := []string{
		"8.8.8.8",
		"1.1.1.1",
		"203.0.113.10", // VPS
		"142.250.4.100",  // google
		"172.32.0.1",     // TEPAT di luar 172.16/12
		"172.15.255.255", // TEPAT di luar 172.16/12 (sisi bawah)
		"100.63.255.255", // TEPAT di luar 100.64/10
		"100.128.0.0",    // TEPAT di luar 100.64/10
		"11.0.0.1",       // tepat di luar 10/8
		"2606:4700::1111",
	}
	for _, s := range publik {
		if isLocalDest(netip.MustParseAddr(s)) {
			t.Errorf("%s seharusnya dianggap internet, bukan lokal", s)
		}
	}
}

// localPrivateIPv4 mencari alamat privat milik mesin ini (mis. IP WiFi), dipakai
// sebagai pengganti "server di LAN" yang sesungguhnya.
func localPrivateIPv4(t *testing.T) netip.Addr {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("tidak bisa membaca interface: %v", err)
	}
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.Is4() && ip.IsPrivate() {
				return ip
			}
		}
	}
	t.Skip("mesin ini tidak punya alamat IPv4 privat, lewati tes LAN")
	return netip.Addr{}
}

// Membuktikan: koneksi ke alamat LAN disambungkan LANGSUNG, tidak lewat SOCKS.
// Ini jaring pengaman kalau rute bypass gagal dipasang - tanpa ini, koneksi ke
// server kantor (mis. 10.175.10.61) menunggu timeout panjang lalu gagal.
func TestTunSocksLANLangsungTanpaSocks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	lanIP := localPrivateIPv4(t)
	ln, err := net.Listen("tcp", net.JoinHostPort(lanIP.String(), "0"))
	if err != nil {
		t.Skipf("tidak bisa listen di %s: %v", lanIP, err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); io.Copy(c, c) }(c)
		}
	}()
	lanPort := uint16(ln.Addr().(*net.TCPAddr).Port)

	// SOCKS diarahkan ke server tiruan yang MENCATAT permintaan. Kalau implementasi
	// salah dan menyalurkan trafik LAN lewat VPS, catatan itu akan terisi.
	socksAddr, gotDst := startMockSocks(t, ln.Addr().String())

	ts, err := newTunSocksStack(1400, &socksDialer{proxy: socksAddr, timeout: 3 * time.Second}, nil)
	if err != nil {
		t.Fatalf("newTunSocksStack: %v", err)
	}
	clientStack, clientEP := newClientStack(t, tcpip.AddrFrom4([4]byte{10, 9, 0, 2}), 1400)
	wireEndpoints(ctx, clientEP, ts.ep)

	dst := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(lanIP.As4()), Port: lanPort}
	dialCtx, dialCancel := context.WithTimeout(ctx, 10*time.Second)
	defer dialCancel()
	conn, err := gonet.DialContextTCP(dialCtx, clientStack, dst, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("koneksi ke LAN %s:%d gagal padahal harus langsung: %v", lanIP, lanPort, err)
	}
	defer conn.Close()

	want := []byte("halo LAN")
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := conn.Write(want); err != nil {
		t.Fatalf("tulis: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("baca: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("data LAN tidak utuh: %q != %q", got, want)
	}

	// Inti tes: trafik LAN TIDAK boleh menyentuh SOCKS sama sekali.
	select {
	case d := <-gotDst:
		t.Fatalf("trafik LAN salah disalurkan lewat VPS (SOCKS diminta menyambung ke %s)", d)
	default:
	}
}

// Tabel rute macOS saat WiFi dan tunnel menyala bersamaan. Rute 0.0.0.0/1 milik
// tunnel sengaja ikut disertakan: itulah alasan "route -n get default" tidak bisa
// dipakai untuk memeriksa jalur asli.
const netstatSample = `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            10.62.11.1         UGScg                 en0
0/1                link#24            UCSI                utun6
10.62.11/24        link#11            UCS                   en0      !
127.0.0.1          127.0.0.1          UH                    lo0
169.254            link#11            UCS                   en0      !
`

func TestParseDefaultRoutes(t *testing.T) {
	got := parseDefaultRoutes(netstatSample, "utun6")
	want := [][2]string{{"10.62.11.1", "en0"}}
	if len(got) != 1 || got[0] != want[0] {
		t.Fatalf("parseDefaultRoutes = %v, mau %v", got, want)
	}
}

func TestParseDefaultRoutesAbaikanTunnelDanGatewayBukanIP(t *testing.T) {
	out := `default            link#24            UCSg                utun6
default            192.168.1.1        UGScg                 en0
`
	// Baris pertama punya tujuan "default" tapi interfacenya tunnel kita sendiri,
	// DAN gatewaynya bukan alamat IP - keduanya harus dilewati.
	got := parseDefaultRoutes(out, "utun6")
	if len(got) != 1 || got[0] != [2]string{"192.168.1.1", "en0"} {
		t.Fatalf("parseDefaultRoutes = %v", got)
	}
}

func TestPickReplacementGateway(t *testing.T) {
	wifi := [2]string{"10.62.11.1", "en0"}
	hotspot := [2]string{"172.20.10.1", "en0"}
	eth := [2]string{"192.168.1.1", "en5"}

	cases := []struct {
		nama   string
		routes [][2]string
		curGw  string
		mau    [2]string
		pindah bool
	}{
		{"gateway tidak berubah", [][2]string{wifi}, wifi[0], [2]string{}, false},
		{"pindah ke hotspot", [][2]string{hotspot}, wifi[0], hotspot, true},
		{
			// WiFi + Ethernet menyala bersamaan: urutan bisa bertukar sendiri, tapi
			// selama gateway yang dipakai tunnel masih ada, tidak ada yang berpindah.
			"dua default, yang lama masih ada",
			[][2]string{eth, wifi}, wifi[0], [2]string{}, false,
		},
		{"tabel rute kosong", nil, wifi[0], [2]string{}, false},
	}
	for _, c := range cases {
		t.Run(c.nama, func(t *testing.T) {
			gw, iface, moved := pickReplacementGateway(c.routes, c.curGw)
			if moved != c.pindah {
				t.Fatalf("moved = %v, mau %v", moved, c.pindah)
			}
			if moved && (gw != c.mau[0] || iface != c.mau[1]) {
				t.Fatalf("dapat %s/%s, mau %s/%s", gw, iface, c.mau[0], c.mau[1])
			}
		})
	}
}
