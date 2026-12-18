package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

const testCA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampleEx"

func TestProvisionScriptMatchesReference(t *testing.T) {
	for _, c := range []struct{ ca, host, file string }{
		{testCA, "vpn.example.com", "testdata/provision_ca.sh"},
		{"", "203.0.113.10", "testdata/provision_noca.sh"},
	} {
		want, err := os.ReadFile(c.file)
		if err != nil {
			t.Fatal(err)
		}
		got, err := buildProvisionScript(c.ca, c.host)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("%s: skrip berbeda dari acuan", c.file)
		}
	}
	if _, err := buildProvisionScript("ssh-rsa x'; rm -rf /", ""); err == nil {
		t.Error("CA tidak valid harus ditolak")
	}
	if _, err := buildProvisionScript("", "vpn.example.com'; rm -rf /"); err == nil {
		t.Error("alamat VPS tidak valid harus ditolak")
	}
}

func TestPasswordInteropWithNode(t *testing.T) {
	node := "scrypt$16384$8$1$GElLvo3QbMMqsSK4q/SgaA==$yWE8t0OVjl3+Krt+Qk4dmsYh6to5Av7EsmnSX2cPEs4=" // dibuat versi Node lama: hash lama tetap berlaku
	if !verifyPassword("rahasia123", node) || verifyPassword("salah12345", node) {
		t.Fatal("hash Node tidak cocok")
	}
	h, err := hashPassword("passwordku")
	if err != nil || !verifyPassword("passwordku", h) {
		t.Fatal("hash Go gagal")
	}
	if _, err := hashPassword("pendek"); err == nil {
		t.Fatal("password pendek harus ditolak")
	}
}

func TestPrivateCIDRsMatchCore(t *testing.T) {
	src, err := os.ReadFile("../core/tun2socks.go")
	if err != nil {
		t.Skip(err)
	}
	for _, c := range privateCIDRs {
		if !strings.Contains(string(src), `"`+c+`"`) {
			t.Errorf("%s tidak ada di core/tun2socks.go", c)
		}
	}
}

func TestAccessFlow(t *testing.T) {
	t.Setenv("TUNNELKU_DIR", t.TempDir())
	email := "Budi@Contoh.co.id"
	if err := ensureUserKey(email); err != nil {
		t.Fatal(err)
	}
	code := requestCode(email)
	if !strings.HasPrefix(code, reqPrefix) {
		t.Fatal("kode permintaan salah:", code)
	}
	req, err := parseRequest(code)
	if err != nil || req.Email != "budi@contoh.co.id" || !strings.HasPrefix(req.Fp, "SHA256:") {
		t.Fatal(req, err)
	}
	if _, err := ensureCa(); err != nil {
		t.Fatal(err)
	}
	reg, _ := parseRegistry([]byte("{}"))
	if _, err := approve(reg, req, 30, "vps.contoh.com"); err == nil {
		t.Fatal("email belum terdaftar harus ditolak")
	}
	added, err := addEmails(reg, []string{"budi@contoh.co.id", "", "ani@contoh.co.id"})
	if err != nil || len(added) != 2 {
		t.Fatal(added, err)
	}
	if _, err := approve(reg, req, 31, "vps.contoh.com"); err == nil {
		t.Fatal("masa berlaku aneh harus ditolak")
	}
	ac, err := approve(reg, req, 30, "vps.contoh.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := installAccess(ac, "ani@contoh.co.id"); err == nil {
		t.Fatal("kode akses untuk email lain harus ditolak")
	}
	r, err := installAccess(ac, email)
	if err != nil {
		t.Fatal(err)
	}
	info := r["info"].(CertInfo)
	if info.KeyID != "budi@contoh.co.id" || info.Serial != 1 || len(info.Principals) != 1 || info.Principals[0] != AccessUser {
		t.Fatalf("%+v", info)
	}
	cfg := defaultConfig()
	cfg.Account.Email = "budi@contoh.co.id"
	st := accountStatus(cfg, "")
	if st.Cert == nil || st.Cert.Expired || st.Target == nil || st.Target.Host != "vps.contoh.com" || st.Target.Via != "sertifikat" {
		t.Fatalf("%+v", st)
	}
	if *st.Cert.DaysLeft < 29 || *st.Cert.DaysLeft > 30 {
		t.Fatal("sisa hari:", *st.Cert.DaysLeft)
	}
	// Kunci baru (laptop baru): sertifikat lama ikut dicabut.
	removeUserKey(email)
	_ = ensureUserKey(email)
	req2, _ := parseRequest(requestCode(email))
	if _, err := approve(reg, req2, 90, "vps.contoh.com"); err != nil {
		t.Fatal(err)
	}
	if len(reg.RevokedSerials) != 1 || reg.RevokedSerials[0] != 1 || reg.NextSerial != 3 {
		t.Fatalf("%+v", reg)
	}
	if err := revoke(reg, "budi@contoh.co.id"); err != nil || reg.Users["budi@contoh.co.id"].Status != "revoked" {
		t.Fatal(err)
	}
	if krlSpec(reg) != "serial: 1\nserial: 2\n" {
		t.Fatalf("%q", krlSpec(reg))
	}
	removeUser(reg, "ani@contoh.co.id")
	if _, ok := reg.Users["ani@contoh.co.id"]; ok {
		t.Fatal("ani harus terhapus")
	}
	v := userView(reg.Users["budi@contoh.co.id"], map[string]string{})
	if v.State != "revoked" || v.CanRenew || *v.Serial != 2 {
		t.Fatalf("%+v", v)
	}
}

func TestParseLastSeen(t *testing.T) {
	j := "1765000000.123 vps sshd[1]: Accepted publickey for tunnelku from 1.2.3.4 port 5 ssh2: ED25519-CERT SHA256:x ID budi@contoh.co.id (serial 3) CA ED25519 SHA256:y\n" +
		"1765000100 vps sshd[2]: Accepted publickey for tunnelku from 1.2.3.4 port 5 ssh2: ED25519-CERT SHA256:x ID Budi@contoh.co.id (serial 3) CA ED25519 SHA256:y\n"
	s := parseLastSeen(j)
	if s["budi@contoh.co.id"] != time.Unix(1765000100, 0).UTC().Format(isoMillis) {
		t.Fatal(s)
	}
}

func TestRegistryInteropWithJS(t *testing.T) {
	js := `{"v":1,"nextSerial":"4","revokedSerials":[1,"2",null],"users":{"a@b.co":{"email":"a@b.co","status":"active","pub":"ssh-ed25519 AAAA","certs":[{"serial":3,"validTo":"2099-01-01T00:00:00.000Z","issuedAt":"2026-01-01T00:00:00.000Z"}]}}}`
	reg, err := parseRegistry([]byte(js))
	if err != nil || len(reg.RevokedSerials) != 2 || reg.Users["a@b.co"].Certs[0].Serial != 3 {
		t.Fatalf("%+v %v", reg, err)
	}
	v := userView(reg.Users["a@b.co"], nil)
	if v.State != "active" || !v.CanRenew {
		t.Fatalf("%+v", v)
	}
}

// JSON null (bukan []) membuat init tampilan error sebelum dropdown hari terisi.
func TestEmptyLogsIsArray(t *testing.T) {
	b, _ := json.Marshal((&Logger{}).Lines())
	if string(b) != "[]" {
		t.Fatal(string(b))
	}
}

func TestBypassDomainsPatch(t *testing.T) {
	c := &Config{}
	err := c.applyPatch(map[string]any{"browsingVpn": map[string]any{"bypassDomains": []any{
		"https://IB.Kantor.co.id:8443/login?x=1", "*.kantor.co.id", "kantor.co.id", "", "  mail.example.com.  ",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ib.kantor.co.id", "kantor.co.id", "mail.example.com"}
	if strings.Join(c.BrowsingVPN.BypassDomains, ",") != strings.Join(want, ",") {
		t.Fatalf("dapat %v, mau %v", c.BrowsingVPN.BypassDomains, want)
	}
	c.BrowsingVPN.BypassDomains = []string{"lama.example.com"}
	err = c.applyPatch(map[string]any{"browsingVpn": map[string]any{"bypassDomains": []any{"intranet", "baik.example.com"}}})
	if err == nil || !strings.Contains(err.Error(), "intranet") {
		t.Fatalf("baris tidak valid harus ditolak, dapat err=%v", err)
	}
	if strings.Join(c.BrowsingVPN.BypassDomains, ",") != "lama.example.com" {
		t.Fatalf("daftar lama tidak boleh berubah saat ditolak: %v", c.BrowsingVPN.BypassDomains)
	}
}
