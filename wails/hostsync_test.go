package main

import (
	"encoding/json"
	"os"
	"testing"
)

func TestParseHostBanner(t *testing.T) {
	for _, c := range []struct {
		in, host string
		ok       bool
	}{
		{"TUNNELKU-HOST: Baru.Example.com\r", "baru.example.com", true},
		{"TUNNELKU-HOST: -oProxyCommand=x", "", true},
		{"TUNNELKU-HOST:", "", true},
		{"Permission denied (publickey).", "", false},
	} {
		if h, ok := parseHostBanner(c.in); h != c.host || ok != c.ok {
			t.Errorf("%q: %q %v", c.in, h, ok)
		}
	}
}

func TestSyncHost(t *testing.T) {
	t.Setenv("TUNNELKU_DIR", t.TempDir())
	const email = "budi@example.com"
	if err := os.MkdirAll(accountDir(email), 0o700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(accessInfo{Host: "lama.example.com", Port: 443, User: AccessUser})
	if err := os.WriteFile(infoPath(email), b, 0o600); err != nil {
		t.Fatal(err)
	}
	log := &Logger{}
	step := func(name, connected, announced, host, prev string) {
		t.Helper()
		syncHost(Target{Email: email, Host: connected}, announced, log)
		if i := readInfo(email); i == nil || i.Host != host || i.PrevHost != prev || i.Port != 443 || i.User != AccessUser {
			t.Fatalf("%s: %+v", name, i)
		}
	}
	step("tanpa pengumuman", "lama.example.com", "", "lama.example.com", "")
	step("domain diganti", "lama.example.com", "baru.example.com", "baru.example.com", "lama.example.com")
	step("masih lewat cadangan", "lama.example.com", "baru.example.com", "baru.example.com", "lama.example.com")

	// tunnelTarget memakai alamat baru dengan alamat lama sebagai cadangan.
	if err := os.WriteFile(keyPath(email), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tg, err := tunnelTarget(defaultConfig(), AccountStatus{Email: email, Cert: &CertInfo{}})
	if err != nil || tg.Host != "baru.example.com" || tg.PrevHost != "lama.example.com" || tg.Email != email {
		t.Fatalf("target: %+v %v", tg, err)
	}
	step("alamat baru jalan", "baru.example.com", "baru.example.com", "baru.example.com", "")
}
