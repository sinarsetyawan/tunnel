package main

// Pengecualian berbasis domain untuk mode tunsocks: domain tertentu (mis. sistem
// internal kantor) harus tetap lewat jalur asli, bukan lewat VPS.
//
// Tunnel ini bekerja di lapisan IP - yang dilihatnya cuma alamat tujuan, bukan nama
// domain. Jadi nama diterjemahkan jadi alamat lewat satu-satunya tempat yang tahu
// keduanya: kueri DNS yang lewat tunnel. Saat sebuah nama yang dikecualikan
// ditanyakan, jawabannya diambil dari resolver jaringan asli (resolver kantor sering
// satu-satunya yang tahu nama internal), lalu tiap IP di jawaban itu dipasangi rute
// host lewat gateway asli dan dicatat supaya koneksi ke sana disambungkan langsung.

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"golang.org/x/net/dns/dnsmessage"
)

// Batas jumlah rute host yang dipasang. CDN besar bisa menjawab dengan alamat
// berbeda-beda tiap kueri; tanpa batas, tabel rute bisa membengkak tanpa henti.
const maxSplitRoutes = 256

// normalizeBypassDomains merapikan daftar dari pengguna: huruf kecil, tanpa spasi,
// tanpa awalan "*." atau titik. "*.kantor.example.co.id" dan "kantor.example.co.id" sama
// saja - keduanya mencakup domain itu beserta seluruh subdomainnya.
func normalizeBypassDomains(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "*.")
		d = strings.Trim(d, ".")
		if d == "" || seen[d] || strings.ContainsAny(d, " \t/\\:") {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}

// matchesDomain mencocokkan nama host dengan daftar domain: sama persis atau
// subdomain darinya. Dicocokkan per label (lewat awalan "."), supaya
// "kantor.example.co.id" tidak ikut mencocoki "bukankantor.example.co.id".
func matchesDomain(name string, domains []string) bool {
	name = strings.ToLower(strings.Trim(strings.TrimSpace(name), "."))
	for _, d := range domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

// dnsQuestionName membaca nama yang ditanyakan dari sebuah kueri DNS.
// Mengembalikan "" kalau pesannya tidak bisa dibaca - penanganannya lalu kembali
// ke jalur biasa (lewat VPS), bukan gagal.
func dnsQuestionName(msg []byte) string {
	var p dnsmessage.Parser
	if _, err := p.Start(msg); err != nil {
		return ""
	}
	q, err := p.Question()
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
}

// dnsAnswerIPs mengambil seluruh alamat A/AAAA dari jawaban DNS. Jawaban yang
// terpotong atau rusak di tengah jalan tetap memberi alamat yang sudah terbaca.
func dnsAnswerIPs(msg []byte) []netip.Addr {
	var p dnsmessage.Parser
	if _, err := p.Start(msg); err != nil {
		return nil
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil
	}
	var out []netip.Addr
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			return out // termasuk ErrSectionDone: seluruh jawaban sudah dibaca
		}
		switch h.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return out
			}
			out = append(out, netip.AddrFrom4(r.A))
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return out
			}
			out = append(out, netip.AddrFrom16(r.AAAA))
		default:
			if err := p.SkipAnswer(); err != nil {
				return out
			}
		}
	}
}

// splitRoutes mencatat IP milik domain yang dikecualikan, beserta rute host yang
// dipasang untuknya. Aman dipakai dari banyak goroutine: tiap kueri DNS ditangani
// di goroutine sendiri.
type splitRoutes struct {
	mu   sync.Mutex
	gw   string
	ips  map[netip.Addr]bool
	emit Emitter
}

func newSplitRoutes(gw string, emit Emitter) *splitRoutes {
	return &splitRoutes{gw: gw, ips: map[netip.Addr]bool{}, emit: emit}
}

func (s *splitRoutes) log(level, msg string) {
	if s != nil && s.emit != nil {
		s.emit(Event{Type: "log", Level: level, Msg: msg})
	}
}

// has menjawab apakah koneksi ke alamat ini harus disambungkan langsung.
func (s *splitRoutes) has(a netip.Addr) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ips[a]
}

// add memasang rute host lewat gateway asli lalu mencatat alamatnya.
//
// IPv6 dicatat tanpa rute: tunnel ini hanya mengambil alih routing IPv4
// (0.0.0.0/1 + 128.0.0.0/1), jadi trafik IPv6 memang sudah lewat jalur asli.
func (s *splitRoutes) add(a netip.Addr) {
	if s == nil || !a.IsValid() {
		return
	}
	a = a.Unmap()
	// Alamat lokal sudah punya rute pengecualiannya sendiri (lihat bypass CIDR).
	if isLocalDest(a) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ips[a] {
		return
	}
	if len(s.ips) >= maxSplitRoutes {
		s.log("warn", fmt.Sprintf("Batas rute pengecualian domain tercapai (%d); alamat baru akan lewat VPS.", maxSplitRoutes))
		return
	}
	if a.Is4() {
		if err := s.pin(a); err != nil {
			s.log("warn", fmt.Sprintf("Gagal memasang rute langsung untuk %s: %v", a, err))
			return
		}
	}
	s.ips[a] = true
	s.log("info", fmt.Sprintf("Lewat jalur asli (bukan VPS): %s", a))
}

// pin memasang rute host lewat gateway asli. Pemanggil harus sudah memegang s.mu.
func (s *splitRoutes) pin(a netip.Addr) error {
	return pinRoute(netip.PrefixFrom(a, 32), s.gw)
}

// setGateway memasang ulang seluruh rute ke gateway baru setelah laptop berpindah
// jaringan. Tanpa ini rute lama menunjuk gateway yang sudah tidak ada dan domain
// yang dikecualikan justru jadi tidak bisa dibuka sama sekali.
func (s *splitRoutes) setGateway(gw string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gw = gw
	for a := range s.ips {
		if !a.Is4() {
			continue
		}
		if err := s.pin(a); err != nil {
			s.log("warn", fmt.Sprintf("Gagal memasang ulang rute langsung untuk %s: %v", a, err))
		}
	}
}

// teardown menghapus semua rute yang dipasang, dipanggil saat tunnel dimatikan.
func (s *splitRoutes) teardown() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for a := range s.ips {
		if a.Is4() {
			unpinRoute(netip.PrefixFrom(a, 32))
		}
	}
	s.ips = map[netip.Addr]bool{}
}

// parseDHCPResolvers membaca daftar DNS dari keluaran `ipconfig getpacket <iface>`
// macOS, baris: "domain_name_server (ip_mult): {10.175.4.4, 10.175.4.5}".
func parseDHCPResolvers(out string) []netip.Addr {
	var res []netip.Addr
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || !strings.HasPrefix(k, "domain_name_server") {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), "{}")
		for _, f := range strings.Split(v, ",") {
			if a, err := netip.ParseAddr(strings.TrimSpace(f)); err == nil && a.Is4() && !a.IsLoopback() {
				res = append(res, a)
			}
		}
	}
	return res
}

func parseScutilResolvers(out string) []netip.Addr {
	var res []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "nameserver[") {
			continue
		}
		_, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		a, err := netip.ParseAddr(strings.TrimSpace(v))
		// IPv6 dilewati: rute pengecualian yang dipasang tunnel ini hanya IPv4.
		if err != nil || !a.Is4() || a.IsLoopback() || a.IsLinkLocalUnicast() || seen[a] {
			continue
		}
		seen[a] = true
		res = append(res, a)
	}
	return res
}
