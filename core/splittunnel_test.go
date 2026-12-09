package main

import (
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestNormalizeBypassDomains(t *testing.T) {
	got := normalizeBypassDomains([]string{
		"*.kantor.example.co.id",  // bentuk wildcard yang biasa ditulis orang
		"  KANTOR.Example.co.id ", // dobel setelah dirapikan: huruf besar + spasi
		".internal.lan.",
		"",
		"ada spasi.com", // tidak valid
		"https://x.com", // tidak valid (ada "/" dan ":")
	})
	want := []string{"kantor.example.co.id", "internal.lan"}
	if len(got) != len(want) {
		t.Fatalf("normalizeBypassDomains = %v, mau %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("normalizeBypassDomains = %v, mau %v", got, want)
		}
	}
}

func TestMatchesDomain(t *testing.T) {
	domains := []string{"kantor.example.co.id"}
	cases := []struct {
		name string
		mau  bool
	}{
		{"kantor.example.co.id", true},
		{"ib.kantor.example.co.id", true},
		{"a.b.kantor.example.co.id", true},
		{"KANTOR.EXAMPLE.CO.ID", true},
		{"kantor.example.co.id.", true}, // nama DNS lengkap diakhiri titik
		// Jangan sampai cocok hanya karena kebetulan berakhiran sama.
		{"bukankantor.example.co.id", false},
		{"kantor.example.co.id.jahat.com", false},
		{"co.id", false},
		{"", false},
	}
	for _, c := range cases {
		if got := matchesDomain(c.name, domains); got != c.mau {
			t.Errorf("matchesDomain(%q) = %v, mau %v", c.name, got, c.mau)
		}
	}
}

// dnsExchange menyusun sepasang kueri + jawaban DNS sungguhan untuk diuji.
func dnsExchange(t *testing.T, name string, ips []string) (query, resp []byte) {
	t.Helper()
	n := dnsmessage.MustNewName(name)
	q := dnsmessage.Question{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}

	qb := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1})
	if err := qb.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := qb.Question(q); err != nil {
		t.Fatal(err)
	}
	query, err := qb.Finish()
	if err != nil {
		t.Fatal(err)
	}

	rb := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, Response: true})
	if err := rb.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := rb.Question(q); err != nil {
		t.Fatal(err)
	}
	if err := rb.StartAnswers(); err != nil {
		t.Fatal(err)
	}
	h := dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: 60}
	// CNAME di depan A: jawaban nyata sering begini, dan parser harus melewatinya
	// tanpa tersandung alih-alih berhenti di record pertama yang bukan A.
	if err := rb.CNAMEResource(h, dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("alias.example.com.")}); err != nil {
		t.Fatal(err)
	}
	for _, ip := range ips {
		a := netip.MustParseAddr(ip)
		if a.Is4() {
			if err := rb.AResource(h, dnsmessage.AResource{A: a.As4()}); err != nil {
				t.Fatal(err)
			}
		} else if err := rb.AAAAResource(h, dnsmessage.AAAAResource{AAAA: a.As16()}); err != nil {
			t.Fatal(err)
		}
	}
	resp, err = rb.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return query, resp
}

func TestDnsQuestionNameDanAnswerIPs(t *testing.T) {
	query, resp := dnsExchange(t, "ib.kantor.example.co.id.", []string{"203.0.113.7", "2001:db8::1"})

	if got := dnsQuestionName(query); got != "ib.kantor.example.co.id" {
		t.Fatalf("dnsQuestionName = %q", got)
	}
	got := dnsAnswerIPs(resp)
	want := []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8::1")}
	if len(got) != len(want) {
		t.Fatalf("dnsAnswerIPs = %v, mau %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("dnsAnswerIPs = %v, mau %v", got, want)
		}
	}
}

func TestDnsParsingTidakPanikPadaPesanRusak(t *testing.T) {
	for _, bad := range [][]byte{nil, {}, {0x00}, []byte("bukan dns sama sekali")} {
		if got := dnsQuestionName(bad); got != "" {
			t.Errorf("dnsQuestionName(%q) = %q, mau kosong", bad, got)
		}
		if got := dnsAnswerIPs(bad); len(got) != 0 {
			t.Errorf("dnsAnswerIPs(%q) = %v, mau kosong", bad, got)
		}
	}
}

func TestParseScutilResolvers(t *testing.T) {
	out := `DNS configuration

resolver #1
  search domain[0] : lan
  nameserver[0] : 10.62.11.1
  nameserver[1] : 10.62.11.2
  nameserver[2] : fe80::1%en0
  flags    : Request A records

resolver #2
  domain   : local
  nameserver[0] : 127.0.0.1
`
	got := parseScutilResolvers(out)
	want := []netip.Addr{netip.MustParseAddr("10.62.11.1"), netip.MustParseAddr("10.62.11.2")}
	if len(got) != len(want) {
		t.Fatalf("parseScutilResolvers = %v, mau %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("parseScutilResolvers = %v, mau %v", got, want)
		}
	}
}

// splitRoutes dipakai dari banyak goroutine (satu per kueri DNS); nil-nya juga
// harus aman karena stack boleh dibuat tanpa pengecualian domain sama sekali.
func TestSplitRoutesNilAman(t *testing.T) {
	var s *splitRoutes
	s.add(netip.MustParseAddr("203.0.113.1"))
	s.setGateway("192.168.1.1")
	s.teardown()
	if s.has(netip.MustParseAddr("203.0.113.1")) {
		t.Fatal("splitRoutes nil tidak boleh mengaku punya alamat")
	}
}

func TestSplitRoutesAbaikanAlamatLokal(t *testing.T) {
	// Alamat privat sudah punya rute pengecualiannya sendiri (bypass CIDR), jadi
	// tidak boleh ikut dipasangi rute host - itu cuma menduplikasi dan mengotori
	// tabel rute. Tidak ada route(8) yang dipanggil di sini.
	s := newSplitRoutes("192.168.1.1", nil)
	for _, ip := range []string{"192.168.1.50", "10.1.2.3", "127.0.0.1", "169.254.1.1", "100.64.0.1"} {
		a := netip.MustParseAddr(ip)
		s.add(a)
		if s.has(a) {
			t.Errorf("%s tidak boleh dicatat sebagai rute pengecualian domain", ip)
		}
	}
}
