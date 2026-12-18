package main

// Mode "tunsocks": full-tunnel di atas TCP.
//
// Kenapa ada mode ini padahal sudah ada RunFullTunnel (WireGuard)? Karena sebagian
// jaringan (mis. kantor) memblokir SELURUH UDP keluar, sehingga WireGuard tidak
// mungkin jalan di sana. Mode ini memakai jalur yang sama dengan Browsing VPN biasa
// - SSH ke VPS lewat TCP 443 - tetapi menangkap SELURUH trafik laptop lewat
// interface utun asli, jadi semua aplikasi ikut (bukan cuma yang sadar proxy).
//
// Alurnya: utun menerima paket IP mentah -> diumpankan ke TCP/IP stack userspace
// (gvisor netstack) -> tiap koneksi TCP yang muncul disambungkan ke tujuan lewat
// SOCKS5 di VPS. Kueri DNS (UDP 53) diterjemahkan jadi DNS-over-TCP supaya tetap
// jalan walau UDP diblokir.

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	nicID      = 1
	dnsPort    = 53
	dnsTimeout = 8 * time.Second
	// Batas menyambung + negosiasi SOCKS. Dibuat pendek: tiap percobaan yang macet
	// menyandera satu kanal SSH selama itu, dan saat jalur bermasalah percobaan
	// menumpuk sampai mencekik satu-satunya koneksi TCP ke VPS.
	socksDialTimeout = 8 * time.Second
	maxDNSResponse   = 64 * 1024
	// Uji kesehatan jalur SOCKS. Sengaja LEBIH longgar daripada socksDialTimeout:
	// uji yang lebih galak daripada trafik sungguhan akan memvonis jalur mati
	// padahal koneksi biasa masih berhasil. Di jalur TCP-di-dalam-TCP seperti ini
	// membuka kanal SSH baru memang bisa tertahan beberapa detik saat jalur sibuk.
	socksProbeTimeout = 12 * time.Second
	// Jarak minimal antar uji kesehatan. Tiap uji membuka kanal SSH baru di koneksi
	// TCP yang sama dengan trafik pengguna, jadi menguji tiap 3 detik justru
	// menambah beban di tempat yang sedang diukur.
	socksProbeEvery = 10 * time.Second
	// Selama masih ada koneksi sungguhan yang berhasil tersambung lewat VPS dalam
	// kurun ini, jalur jelas hidup dan tidak perlu diuji sama sekali.
	socksGoodFor = 25 * time.Second
	// Jumlah koneksi SOCKS "hangat" yang disiapkan (lihat socksDialer.startPool).
	// Tiap koneksi hanya satu kanal SSH + satu thread microsocks yang menganggur.
	// Satu halaman web membuka belasan koneksi sekaligus; yang tidak kebagian
	// koneksi hangat menunggu dua RTT tambahan ke VPS.
	socksWarmPool = 12
)

// Jaringan lokal/privat yang secara bawaan TIDAK dilewatkan tunnel: printer, NAS,
// server kantor, dan sejenisnya harus tetap dijangkau lewat jalur asli, karena VPS
// di internet jelas tidak bisa menjangkau alamat privat di jaringan pengguna.
var defaultBypassCIDRs = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16", // link-local
	"100.64.0.0/10",  // CGNAT operator
}

// isLocalDest menandai tujuan yang harus ditangani langsung, bukan lewat VPS.
func isLocalDest(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() || a.IsMulticast() ||
		// 100.64.0.0/10 (CGNAT) tidak termasuk IsPrivate(), tapi tetap bukan
		// alamat yang bisa dijangkau dari VPS.
		(a.Is4() && a.As4()[0] == 100 && a.As4()[1] >= 64 && a.As4()[1] <= 127)
}

// tunSocksStack membungkus netstack beserta penyalur SOCKS-nya. Dipisah dari urusan
// TUN/route supaya bisa diuji tanpa hak admin (lihat tun2socks_test.go).
type tunSocksStack struct {
	stack  *stack.Stack
	ep     *channel.Endpoint
	dialer *socksDialer
	emit   Emitter

	warnMu   sync.Mutex // lihat warnLimited
	warnLast map[string]time.Time
	warnSkip map[string]int

	// Pengecualian berbasis domain (lihat splittunnel.go). Boleh nol semua:
	// artinya tidak ada domain yang dikecualikan dan semuanya lewat VPS.
	bypassDomains  []string
	split          *splitRoutes
	directMu       sync.Mutex
	directResolver netip.AddrPort // lewat getDirect/setDirect: diganti saat pindah jaringan
	dnsCache       *dnsCache // nil = tanpa cache
	dnsConns       dnsConns
	dnsFlights     dnsFlights
	active         atomic.Int64
	opened         atomic.Int64
	failed         atomic.Int64
	// Kapan terakhir kali sebuah koneksi sungguhan berhasil tersambung lewat VPS
	// (unix nano). Dipakai uji kesehatan di loop status: jalur yang jelas-jelas
	// sedang dipakai tidak perlu diuji ulang.
	lastGood atomic.Int64
}

func (t *tunSocksStack) markGood() { t.lastGood.Store(time.Now().UnixNano()) }

func (t *tunSocksStack) goodWithin(d time.Duration) bool {
	ns := t.lastGood.Load()
	return ns != 0 && time.Since(time.Unix(0, ns)) < d
}

func newTunSocksStack(mtu uint32, dialer *socksDialer, emit Emitter) (*tunSocksStack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(1024, mtu, "")
	if err := s.CreateNIC(nicID, ep); err != nil {
		return nil, fmt.Errorf("gagal membuat NIC: %v", err)
	}
	// Laptop mengirim paket ke alamat tujuan mana pun di internet; stack harus mau
	// menerima paket yang bukan untuk alamatnya sendiri (promiscuous) dan menjawab
	// atas nama alamat tujuan itu (spoofing).
	if err := s.SetPromiscuousMode(nicID, true); err != nil {
		return nil, fmt.Errorf("gagal menyalakan promiscuous mode: %v", err)
	}
	if err := s.SetSpoofing(nicID, true); err != nil {
		return nil, fmt.Errorf("gagal menyalakan spoofing: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	t := &tunSocksStack{stack: s, ep: ep, dialer: dialer, emit: emit}

	tcpFwd := tcp.NewForwarder(s, 0, 2048, t.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(s, t.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
	return t, nil
}

func (t *tunSocksStack) log(format string, a ...any) {
	if t.emit != nil {
		t.emit(Event{Type: "log", Level: "info", Msg: fmt.Sprintf(format, a...)})
	}
}

func (t *tunSocksStack) warn(format string, a ...any) {
	if t.emit != nil {
		t.emit(Event{Type: "log", Level: "warn", Msg: fmt.Sprintf(format, a...)})
	}
}

const warnEvery = 5 * time.Second

// warnLimited seperti warn, tapi paling banyak satu baris per warnEvery untuk tiap
// key; baris yang disembunyikan dihitung dan disebut di baris berikutnya.
//
// Saat SSH putus, tiap aplikasi mencoba ulang tanpa henti dan menghasilkan puluhan
// kegagalan per detik. Tanpa batas ini log membanjiri pipa stdout ke aplikasi; di
// Windows pipa itu kecil dan WebView2 lambat menelan event, sehingga helper
// tertahan di emit dan seluruh tunnel ikut macet (hang).
func (t *tunSocksStack) warnLimited(key, format string, a ...any) {
	if t.emit == nil {
		return
	}
	now := time.Now()
	t.warnMu.Lock()
	if t.warnLast == nil {
		t.warnLast, t.warnSkip = map[string]time.Time{}, map[string]int{}
	}
	if last, ok := t.warnLast[key]; ok && now.Sub(last) < warnEvery {
		t.warnSkip[key]++
		t.warnMu.Unlock()
		return
	}
	skipped := t.warnSkip[key]
	t.warnLast[key], t.warnSkip[key] = now, 0
	t.warnMu.Unlock()
	msg := fmt.Sprintf(format, a...)
	if skipped > 0 {
		msg += fmt.Sprintf(" (+%d kegagalan serupa disembunyikan)", skipped)
	}
	t.emit(Event{Type: "log", Level: "warn", Msg: msg})
}

// dst mengubah alamat tujuan hasil netstack jadi netip.AddrPort.
func dstAddrPort(id stack.TransportEndpointID) (netip.AddrPort, bool) {
	addr, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap(), id.LocalPort), true
}

func (t *tunSocksStack) handleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	dst, ok := dstAddrPort(id)
	if !ok {
		r.Complete(true)
		return
	}

	// Sambung ke tujuan DULU: kalau gagal, kirim RST supaya aplikasi langsung tahu,
	// bukan menggantung menunggu koneksi yang tidak akan terjadi.
	//
	// Tujuan di jaringan lokal disambungkan langsung dari host, tidak lewat VPS -
	// VPS di internet tidak mungkin menjangkau alamat privat milik pengguna.
	// Normalnya paket seperti ini sudah dicegat rute bypass sebelum masuk tunnel;
	// cabang ini jaring pengamannya kalau rute itu gagal dipasang.
	//
	// Alamat milik domain yang dikecualikan pengguna ikut jalur yang sama: rutenya
	// sudah dipasang lewat gateway asli saat namanya diresolusi (lihat dnsBypass).
	var remote net.Conn
	var err error
	if isLocalDest(dst.Addr()) || t.split.has(dst.Addr()) {
		remote, err = net.DialTimeout("tcp", dst.String(), 5*time.Second)
		if err != nil {
			t.failed.Add(1)
			t.warnLimited("dial-local", "tunsocks: gagal menyambung ke jaringan lokal %s: %v", dst, err)
			r.Complete(true)
			return
		}
	} else if remote, err = t.dialer.DialAddrPort(dst); err != nil {
		t.failed.Add(1)
		t.warnLimited("dial-vps", "tunsocks: gagal menyambung ke %s lewat VPS: %v", dst, err)
		r.Complete(true) // true = kirim RST
		return
	} else {
		// CONNECT yang berhasil = bukti jalur ke VPS hidup, lebih kuat daripada uji
		// buatan di loop status (lihat socksGoodFor).
		t.markGood()
	}

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		remote.Close()
		t.failed.Add(1)
		r.Complete(true)
		return
	}
	r.Complete(false)

	local := gonet.NewTCPConn(&wq, ep)
	t.opened.Add(1)
	t.active.Add(1)
	go func() {
		defer t.active.Add(-1)
		pipe(local, remote)
	}()
}

// handleUDP: UDP tidak bisa disalurkan lewat SOCKS CONNECT (dan microsocks di VPS
// tidak mendukung UDP ASSOCIATE). Yang benar-benar wajib jalan adalah DNS, jadi
// kueri DNS diubah jadi DNS-over-TCP lewat VPS. UDP lain dibiarkan jatuh - aplikasi
// seperti browser otomatis mundur ke TCP kalau QUIC tidak jalan.
func (t *tunSocksStack) handleUDP(r *udp.ForwarderRequest) {
	id := r.ID()
	dst, ok := dstAddrPort(id)
	if !ok {
		return
	}
	if dst.Port() != dnsPort {
		return // dijatuhkan diam-diam
	}

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		return
	}
	conn := gonet.NewUDPConn(&wq, ep)
	go t.serveDNS(conn, dst)
}

// Kueri DNS yang dijawab bersamaan per soket. Resolver sistem bisa mengirim banyak
// kueri dari satu soket; kalau dijawab satu per satu, kueri ke-10 ikut menunggu
// sembilan perjalanan ke VPS sebelumnya.
const dnsParallel = 64

func (t *tunSocksStack) serveDNS(conn *gonet.UDPConn, resolver netip.AddrPort) {
	var wg sync.WaitGroup
	defer func() {
		wg.Wait()
		conn.Close()
	}()
	sem := make(chan struct{}, dnsParallel)
	buf := make([]byte, 1500)
	for {
		if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			return
		}
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		query := append([]byte(nil), buf[:n]...)
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() {
				<-sem
				wg.Done()
			}()
			resp, err := t.dnsQuery(query, resolver)
			if err != nil {
				t.warnLimited("dns", "tunsocks: kueri DNS gagal: %v", err)
				return
			}
			conn.WriteTo(resp, addr)
		}()
	}
}

// dnsQuery memilih jalur yang tepat: resolver di jaringan lokal (mis. DNS kantor)
// ditanya langsung lewat UDP seperti biasa - yang diblokir hanya UDP ke internet,
// bukan UDP di dalam LAN. Resolver publik ditanya lewat VPS memakai DNS-over-TCP.
func (t *tunSocksStack) dnsQuery(query []byte, resolver netip.AddrPort) ([]byte, error) {
	if len(t.bypassDomains) > 0 {
		if name := dnsQuestionName(query); name != "" && matchesDomain(name, t.bypassDomains) {
			return t.dnsBypass(query, resolver)
		}
	}
	if isLocalDest(resolver.Addr()) {
		return dnsOverUDPDirect(query, resolver)
	}
	if resp := t.dnsCache.get(query); resp != nil {
		return resp, nil
	}
	return t.dnsFlights.do(query, func(q []byte) ([]byte, error) {
		resp, err := t.dnsOverTCP(q, resolver)
		if err == nil {
			t.dnsCache.put(q, resp)
		}
		return resp, err
	})
}

// dnsBypass menangani nama yang dikecualikan pengguna: jawabannya diambil lewat
// jalur asli kalau ada resolver yang bisa dihubungi langsung, lalu tiap alamat di
// jawaban itu dipasangi rute host supaya koneksi ke sana tidak lewat VPS.
//
// Kalau tidak ada resolver langsung yang bisa dipakai, namanya tetap diresolusi
// lewat VPS - hasilnya mungkin alamat versi publik, tapi koneksinya tetap keluar
// lewat jalur asli. Sengaja TIDAK jatuh ke dnsOverUDPDirect dengan resolver tunnel:
// paketnya akan masuk kembali ke tunnel ini dan berputar tanpa henti.
func (t *tunSocksStack) dnsBypass(query []byte, resolver netip.AddrPort) ([]byte, error) {
	var resp []byte
	var err error
	if direct := t.getDirect(); direct.IsValid() {
		resp, err = dnsOverUDPDirect(query, direct)
		if err != nil {
			// Resolver jaringan asli tidak menjawab (mis. baru pindah jaringan dan
			// alamatnya sudah tidak ada). Daripada gagal terus, tanya lewat VPS:
			// jawabannya mungkin alamat versi publik, tapi koneksinya tetap keluar
			// lewat jalur asli karena rutenya dipasang di bawah.
			t.warnLimited("dns-direct", "tunsocks: resolver jaringan asli %s tidak menjawab (%v); nama dikecualikan diresolusi lewat VPS", direct.Addr(), err)
			resp, err = t.dnsOverTCP(query, resolver)
		}
	} else {
		resp, err = t.dnsOverTCP(query, resolver)
	}
	if err != nil {
		return nil, err
	}
	for _, ip := range dnsAnswerIPs(resp) {
		t.split.add(ip)
	}
	return resp, nil
}

// dnsOverUDPDirect menanyakan resolver lokal langsung dari host, tanpa tunnel.
// Resolver di jaringan lokal biasanya menjawab dalam milidetik; batas pendek supaya
// cepat jatuh ke VPS kalau resolver itu sudah tidak ada (lihat dnsBypass).
const dnsDirectTimeout = 3 * time.Second

func dnsOverUDPDirect(query []byte, resolver netip.AddrPort) ([]byte, error) {
	c, err := net.DialTimeout("udp", resolver.String(), dnsDirectTimeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(dnsDirectTimeout)); err != nil {
		return nil, err
	}
	if _, err := c.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// dnsOverTCP mengirim satu kueri DNS ke resolver lewat SOCKS memakai TCP (RFC 7766),
// lalu mengembalikan jawabannya tanpa prefix panjang. Koneksi yang masih terbuka
// dari kueri sebelumnya dipakai lebih dulu (lihat dnsconn.go).
func (t *tunSocksStack) dnsOverTCP(query []byte, resolver netip.AddrPort) ([]byte, error) {
	if c := t.dnsConns.get(resolver); c != nil {
		if resp, err := dnsRoundTrip(c, query, dnsReuseTimeout); err == nil {
			t.markGood()
			t.dnsConns.put(resolver, c)
			return resp, nil
		}
		c.Close() // resolver sudah menutupnya: ulang dengan koneksi baru
	}
	c, err := t.dialer.DialAddrPort(resolver)
	if err != nil {
		return nil, err
	}
	t.markGood()
	resp, err := dnsRoundTrip(c, query, dnsTimeout)
	if err != nil {
		c.Close()
		return nil, err
	}
	t.dnsConns.put(resolver, c)
	return resp, nil
}

// pumpTUN menyalin paket dua arah antara interface utun dan netstack.
func (t *tunSocksStack) pumpTUN(ctx context.Context, dev tunDevice, mtu int) {
	const offset = 4 // utun macOS menyisakan 4 byte di depan untuk address family

	// utun -> netstack
	go func() {
		bufs := [][]byte{make([]byte, offset+mtu+4)}
		sizes := make([]int, 1)
		for ctx.Err() == nil {
			n, err := dev.Read(bufs, sizes, offset)
			if err != nil {
				if ctx.Err() == nil {
					t.warn("tunsocks: berhenti membaca dari utun: %v", err)
				}
				return
			}
			for i := 0; i < n; i++ {
				pkt := bufs[i][offset : offset+sizes[i]]
				if len(pkt) < 1 {
					continue
				}
				var proto tcpip.NetworkProtocolNumber
				switch pkt[0] >> 4 {
				case 4:
					proto = header.IPv4ProtocolNumber
				case 6:
					proto = header.IPv6ProtocolNumber
				default:
					continue
				}
				// Paket disalin karena buffer dipakai ulang di iterasi berikutnya
				pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
					Payload: buffer.MakeWithData(pkt),
				})
				t.ep.InjectInbound(proto, pb)
				pb.DecRef()
			}
		}
	}()

	// netstack -> utun
	go func() {
		out := make([]byte, offset+mtu+4)
		for ctx.Err() == nil {
			pb := t.ep.ReadContext(ctx)
			if pb == nil {
				return
			}
			view := pb.ToView()
			size := view.Size()
			if size <= mtu+4 {
				copy(out[offset:], view.AsSlice())
				if _, err := dev.Write([][]byte{out[:offset+size]}, offset); err != nil && ctx.Err() == nil {
					t.warnLimited("tun-write", "tunsocks: gagal menulis ke utun: %v", err)
				}
			}
			view.Release()
			pb.DecRef()
		}
	}()
}

// tunDevice adalah bagian dari wireguard/tun.Device yang dipakai di sini; dibuat
// sebagai antarmuka supaya bisa diganti perangkat tiruan saat pengujian.
type tunDevice interface {
	Read(bufs [][]byte, sizes []int, offset int) (int, error)
	Write(bufs [][]byte, offset int) (int, error)
}

// RunTunSocks menjalankan full-tunnel di atas TCP sampai ctx dibatalkan.
//
// Berbeda dari RunFullTunnel yang memakai WireGuard (UDP), mode ini hanya butuh
// satu koneksi TCP ke VPS (SOCKS yang sudah dibuka SSH di port 443), sehingga
// tetap jalan di jaringan yang memblokir UDP. Butuh hak admin: membuat utun,
// mengubah default route, dan mengatur DNS.
func RunTunSocks(ctx context.Context, cfg Config, emit Emitter) error {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		return fmt.Errorf("mode tunsocks cuma didukung di macOS dan Windows")
	}
	if cfg.SocksProxy == "" {
		return fmt.Errorf("alamat proxy SOCKS belum diisi")
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1500
	}
	tunIP := cfg.TunIP
	if tunIP == "" {
		tunIP = "10.9.0.2"
	}
	if _, err := netip.ParseAddr(tunIP); err != nil {
		return fmt.Errorf("tunIp tidak valid: %q", tunIP)
	}

	// Proxy harus sudah hidup sebelum routing diubah: kalau tidak, begitu default
	// route pindah ke tunnel, laptop kehilangan internet tanpa jalan keluar.
	probe, err := net.DialTimeout("tcp", cfg.SocksProxy, 5*time.Second)
	if err != nil {
		return fmt.Errorf("proxy SOCKS %s belum siap: %w", cfg.SocksProxy, err)
	}
	probe.Close()

	origGw, origIface, err := defaultRoute()
	if err != nil {
		return fmt.Errorf("gagal membaca default route: %w", err)
	}
	emit(Event{Type: "log", Level: "info", Msg: fmt.Sprintf("Default route sekarang: %s lewat %s", origGw, origIface)})

	// Harus dibaca sekarang, selagi pengaturan DNS macOS masih milik jaringan asli.
	bypassDomains := normalizeBypassDomains(cfg.BypassDomains)
	origResolvers := systemResolvers()
	split := newSplitRoutes(origGw, emit)

	tunDev, err := tun.CreateTUN(tunName, cfg.MTU)
	if err != nil {
		return fmt.Errorf("gagal membuat TUN device (butuh hak admin): %w", err)
	}
	name, err := tunDev.Name()
	if err != nil || name == "" {
		tunDev.Close()
		return fmt.Errorf("gagal membaca nama interface TUN: %w", err)
	}

	bypassList := cfg.BypassCIDRs
	if len(bypassList) == 0 {
		bypassList = defaultBypassCIDRs
	}
	bypass := parsePrefixes(bypassList, false, emit)
	excludes := parsePrefixes(cfg.ExcludeIPs, true, emit)

	teardown := func() {
		tunUnroute(tunDev, name)
		for _, p := range bypass {
			unpinRoute(p)
		}
		for _, p := range excludes {
			unpinRoute(p)
		}
		split.teardown()
		resetSystemDNS(cfg.NetworkService)
	}
	fail := func(format string, a ...any) error {
		teardown()
		tunDev.Close()
		return fmt.Errorf(format, a...)
	}

	// pinRoutes memasang rute yang WAJIB lewat jalur asli, bukan tunnel:
	//   - IP VPS, kalau tidak koneksi SSH yang menjadi dasar tunnel ini ikut masuk
	//     ke tunnel sendiri dan terjadi lingkaran;
	//   - jaringan lokal (printer, NAS, server kantor), karena VPS di internet
	//     jelas tidak bisa menjangkau alamat privat milik pengguna.
	//
	// Dibuat sebagai fungsi, bukan sekali jalan, karena jaringan bisa berpindah saat
	// tunnel menyala (ganti WiFi, pindah ke hotspot, DHCP mengganti gateway). Rute
	// lama lalu menunjuk gateway yang sudah tidak ada: paket ke VPS masuk lubang
	// hitam sementara default route masih mengarah ke tunnel, dan seluruh koneksi
	// mati tanpa ada yang menyadarinya. Lihat pemantau di loop status di bawah.
	//
	// pinRoute menghapus rute lama dulu sebelum memasang: route(8) menolak menimpa
	// rute yang sudah ada, jadi tanpa itu pemasangan ulang ke gateway baru gagal.
	pinRoutes := func(gw string, verbose bool) {
		for _, p := range excludes {
			ip := p.Addr().String()
			if err := pinRoute(p, gw); err != nil {
				emit(Event{Type: "log", Level: "warn", Msg: fmt.Sprintf("Gagal menambah rute pengecualian %s: %v", ip, err)})
			} else if verbose {
				emit(Event{Type: "log", Level: "info", Msg: fmt.Sprintf("Rute pengecualian: %s lewat %s", ip, gw)})
			}
		}
		// Jaringan lokal lebih spesifik daripada 0.0.0.0/1 dan 128.0.0.0/1, jadi
		// menang di tabel rute. Subnet yang terhubung langsung sudah punya rute
		// sendiri yang lebih spesifik lagi, jadi tidak terganggu.
		for _, p := range bypass {
			if err := pinRoute(p, gw); err != nil {
				emit(Event{Type: "log", Level: "warn", Msg: fmt.Sprintf("Gagal mengecualikan jaringan lokal %s: %v", p, err)})
			}
		}
	}
	pinRoutes(origGw, true)

	if err := tunConfigure(tunDev, name, tunIP, cfg.MTU); err != nil {
		return fail("%v", err)
	}
	emit(Event{Type: "log", Level: "info", Msg: fmt.Sprintf(
		"Jaringan lokal tetap lewat jalur asli (%s): %s", origIface, strings.Join(bypassList, ", "))})
	if others := conflictingVPNs(); len(others) > 0 {
		emit(Event{Type: "log", Level: "warn", Msg: fmt.Sprintf(
			"PERINGATAN: VPN lain sedang aktif (%s) dan merebut sebagian trafik dari MBG. "+
				"Matikan VPN itu dulu (mis. Cloudflare WARP / 1.1.1.1), kalau tidak koneksi akan putus-putus.",
			strings.Join(others, ", "))})
	}
	dns := cfg.DNSServers
	if len(dns) == 0 {
		dns = []string{"1.1.1.1", "1.0.0.1"}
	}
	if err := setSystemDNS(tunDev, cfg.NetworkService, dns); err != nil {
		emit(Event{Type: "log", Level: "warn", Msg: fmt.Sprintf("Gagal mengatur DNS: %v", err)})
	}

	dialer := &socksDialer{proxy: cfg.SocksProxy, timeout: socksDialTimeout}
	ts, err := newTunSocksStack(uint32(cfg.MTU), dialer, emit)
	if err != nil {
		return fail("gagal menyiapkan TCP/IP stack: %v", err)
	}
	// Latensi rendah: koneksi SOCKS disiapkan lebih dulu dan jawaban DNS disimpan,
	// supaya tiap koneksi baru tidak menunggu bolak-balik ke VPS berkali-kali.
	dialer.startPool(ctx, socksWarmPool)
	ts.dnsCache = newDNSCache()
	if len(bypassDomains) > 0 {
		ts.bypassDomains = bypassDomains
		ts.split = split
		ts.setDirect(pickDirectResolver(origResolvers, split))
		via := "lewat VPS (tidak ada resolver jaringan asli yang bisa dipakai)"
		if d := ts.getDirect(); d.IsValid() {
			via = "lewat resolver jaringan asli " + d.Addr().String()
		}
		emit(Event{Type: "log", Level: "info", Msg: fmt.Sprintf(
			"Domain yang tetap lewat jalur asli: %s. Namanya diresolusi %s.",
			strings.Join(bypassDomains, ", "), via)})
	}
	ts.pumpTUN(ctx, tunDev, cfg.MTU)

	defer func() {
		teardown()
		tunDev.Close()
	}()

	emit(Event{Type: "log", Level: "info", Msg: fmt.Sprintf(
		"Full-tunnel (TCP) aktif di %s lewat SOCKS %s - semua trafik internet lewat VPS, UDP selain DNS tidak dilewatkan.",
		name, cfg.SocksProxy)})
	emit(Event{Type: "ready", Iface: name, Pid: os.Getpid()})

	interval := time.Duration(cfg.StatusInterval * float64(time.Second))
	if interval <= 0 {
		interval = 3 * time.Second
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()

	// Sasaran uji kesehatan: resolver DNS yang dipasang ke macOS. Alamatnya IP
	// mentah, jadi tidak bergantung pada DNS di VPS, dan kalau tujuan ini pun tidak
	// terjangkau lewat tunnel, tunnel memang sudah tidak berguna.
	probeTarget := netip.MustParseAddrPort("1.1.1.1:53")
	if ap, err := netip.ParseAddrPort(net.JoinHostPort(dns[0], "53")); err == nil {
		probeTarget = ap
	}

	// Pengaman: proses ini (root) yang memasang routing, jadi dia juga yang harus
	// memulihkannya kalau SOCKS hilang - misalnya SSH mati atau aplikasi Electron
	// ikut crash sehingga tidak ada yang membongkar tunnel. Tanpa ini, default
	// route tetap mengarah ke tunnel yang sudah mati dan laptop kehilangan internet.
	// Keluar dari fungsi ini otomatis menjalankan teardown (lihat defer di atas).
	//
	// Batasnya dibuat cukup panjang (maxSocksDown x socksProbeEvery, sekitar satu
	// menit) supaya aplikasi sempat menyambung ulang SSH setelah jaringan berpindah,
	// tanpa tunnel terlanjur dibongkar. Selama jeda itu laptop memang tidak punya
	// internet - itu disengaja: lebih baik menunggu daripada diam-diam bocor ke
	// jalur langsung.
	const maxSocksDown = 4
	socksDown := 0
	var lastProbe time.Time

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			// Jaringan bisa berpindah saat tunnel menyala. Rute pengecualian yang
			// dipasang saat start menunjuk gateway lama; kalau tidak diperbarui,
			// paket ke VPS tidak punya jalan keluar dan tunnel mati tanpa pulih.
			if gw, iface, ok := movedAwayFrom(origGw, name); ok {
				emit(Event{Type: "log", Level: "warn", Msg: fmt.Sprintf(
					"Jaringan berpindah (gateway %s lewat %s -> %s lewat %s). Memasang ulang rute pengecualian.",
					origGw, origIface, gw, iface)})
				origGw, origIface = gw, iface
				pinRoutes(gw, false)
				split.setGateway(gw)
				// Resolver jaringan lama (mis. 172.20.10.1 milik hotspot) tidak ada
				// di jaringan baru: tanpa ini nama yang dikecualikan timeout terus.
				if len(ts.bypassDomains) > 0 {
					nr := pickDirectResolver(resolversAfterMove(iface), split)
					ts.setDirect(nr)
					via := "lewat VPS (resolver jaringan baru tidak ditemukan)"
					if nr.IsValid() {
						via = "lewat resolver jaringan baru " + nr.Addr().String()
					}
					emit(Event{Type: "log", Level: "info", Msg: "Domain yang dikecualikan sekarang diresolusi " + via + "."})
				}
			}

			// Jalur yang sedang dipakai tidak perlu diuji sama sekali: koneksi
			// sungguhan yang baru saja berhasil tersambung lewat VPS sudah jadi
			// bukti, dan uji buatan cuma menambah beban di jalur yang sibuk.
			if ts.goodWithin(socksGoodFor) {
				if socksDown > 0 {
					emit(Event{Type: "log", Level: "info", Msg: "Jalur SOCKS ke VPS pulih."})
					socksDown = 0
				}
			} else if now := time.Now(); now.Sub(lastProbe) >= socksProbeEvery {
				lastProbe = now
				// Harus salam SOCKS sungguhan, bukan sekadar TCP connect ke port proxy:
				// listener milik `ssh -L` tetap menerima koneksi walau jalur ke VPS sudah
				// mati, sehingga tunnel yang mampet total terbaca sehat.
				if err := ts.dialer.Probe(probeTarget, socksProbeTimeout); err == nil {
					ts.markGood()
					if socksDown > 0 {
						emit(Event{Type: "log", Level: "info", Msg: "Jalur SOCKS ke VPS pulih."})
					}
					socksDown = 0
				} else {
					socksDown++
					emit(Event{Type: "log", Level: "warn", Msg: fmt.Sprintf(
						"Jalur SOCKS ke VPS tidak merespons (%d/%d): %v", socksDown, maxSocksDown, err)})
					if socksDown >= maxSocksDown {
						return fmt.Errorf("jalur SOCKS ke VPS mati terus-menerus; routing dikembalikan ke normal supaya internet tidak macet")
					}
				}
			}
			emit(Event{
				Type:        "status",
				Online:      socksDown == 0,
				SocksDown:   int64(socksDown),
				ActiveConns: ts.active.Load(),
				Rx:          ts.opened.Load(),
				Tx:          ts.failed.Load(),
			})
		}
	}
}

// pickDirectResolver memilih resolver yang benar-benar bisa dihubungi lewat jalur
// asli, untuk menjawab domain yang dikecualikan.
//
// Resolver di LAN sudah dijamin lewat jalur asli oleh rute bypass. Resolver publik
// perlu rute host sendiri - kalau pemasangannya gagal, resolver itu dilewati:
// menanyainya lewat tunnel akan membuat paketnya masuk kembali ke tunnel ini.
func (t *tunSocksStack) getDirect() netip.AddrPort {
	t.directMu.Lock()
	defer t.directMu.Unlock()
	return t.directResolver
}

func (t *tunSocksStack) setDirect(r netip.AddrPort) {
	t.directMu.Lock()
	t.directResolver = r
	t.directMu.Unlock()
}

func pickDirectResolver(resolvers []netip.Addr, split *splitRoutes) netip.AddrPort {
	for _, r := range resolvers {
		if isLocalDest(r) {
			return netip.AddrPortFrom(r, dnsPort)
		}
		if split.add(r); split.has(r) {
			return netip.AddrPortFrom(r, dnsPort)
		}
	}
	return netip.AddrPort{}
}

// parseDefaultRoutes dipisah dari pemanggilan netstat supaya bisa diuji tanpa
// bergantung pada kondisi jaringan mesin yang menjalankan tes.
func parseDefaultRoutes(out, excludeIface string) [][2]string {
	var routes [][2]string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		// Kolom: Destination Gateway Flags Netif [Expire]
		if len(f) < 4 || f[0] != "default" || f[3] == excludeIface {
			continue
		}
		// Gateway harus alamat IP; "link#11" berarti rute terhubung langsung dan
		// tidak bisa dipakai sebagai tujuan "route add ... <gateway>".
		if _, perr := netip.ParseAddr(f[1]); perr != nil {
			continue
		}
		routes = append(routes, [2]string{f[1], f[3]})
	}
	return routes
}

// movedAwayFrom menjawab apakah laptop benar-benar berpindah dari gateway yang
// dipakai tunnel, lalu memberi penggantinya.
//
// Syaratnya gateway lama HILANG dari tabel rute, bukan sekadar ada gateway lain
// yang lebih diutamakan. Laptop dengan WiFi dan Ethernet menyala bersamaan punya
// lebih dari satu default route, dan urutannya bisa bertukar sendiri; tanpa syarat
// ini rute pengecualian akan dipasang ulang bolak-balik tanpa alasan.
func movedAwayFrom(curGw, excludeIface string) (gateway, iface string, moved bool) {
	return pickReplacementGateway(physicalDefaultRoutes(excludeIface), curGw)
}

// pickReplacementGateway dipisah supaya keputusannya bisa diuji langsung.
func pickReplacementGateway(routes [][2]string, curGw string) (gateway, iface string, moved bool) {
	if len(routes) == 0 {
		return "", "", false // jaringan sedang mati total; tidak ada yang bisa dipasang
	}
	for _, r := range routes {
		if r[0] == curGw {
			return "", "", false
		}
	}
	return routes[0][0], routes[0][1], true
}

// CleanupState adalah sisa jejak satu sesi tunsocks yang perlu dibongkar.
type CleanupState struct {
	Iface          string `json:"iface"`
	NetworkService string `json:"networkService"`
	Pid            int    `json:"pid"`
}

// CleanupTunSocks membongkar pengaturan jaringan yang tertinggal dari sesi yang
// tidak berhenti dengan rapi (aplikasi di-force quit, listrik mati, dll).
//
// Normalnya tidak pernah terpakai: helper membongkar sendiri lewat defer begitu
// stdin ditutup atau menerima SIGTERM. Ini jaring pengaman supaya laptop tidak
// ditinggal dengan default route menunjuk interface yang sudah tidak ada.
func CleanupTunSocks(st CleanupState, emit Emitter) {
	if st.Pid > 0 {
		// Beri kesempatan prosesnya membongkar sendiri dulu - itu lebih lengkap
		// daripada yang bisa kita tebak dari luar (rute pengecualian, split route).
		stopPid(st.Pid)
		time.Sleep(1500 * time.Millisecond)
	}
	cleanupLeftovers(st)
	emit(Event{Type: "log", Level: "info", Msg: "Sisa pengaturan jaringan dari sesi sebelumnya sudah dibersihkan."})
}

// parsePrefixes: daftar IP (host=true) atau CIDR dari konfigurasi. Yang tidak
// terbaca dilewati dengan peringatan, sama seperti route(8) yang menolaknya.
func parsePrefixes(list []string, host bool, emit Emitter) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		var p netip.Prefix
		var err error
		if host {
			var a netip.Addr
			if a, err = netip.ParseAddr(s); err == nil {
				p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
			}
		} else {
			p, err = netip.ParsePrefix(s)
			p = p.Masked()
		}
		if err != nil || !p.Addr().Is4() {
			if emit != nil {
				emit(Event{Type: "log", Level: "warn", Msg: fmt.Sprintf("Alamat %q dilewati: bukan IPv4 yang valid.", s)})
			}
			continue
		}
		out = append(out, p)
	}
	return out
}
