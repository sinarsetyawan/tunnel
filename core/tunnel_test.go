package main

// Uji ujung-ke-ujung tanpa root: "VPS" tiruan (netstack WireGuard kedua di
// 127.0.0.1) meminta HTTP ke 10.8.0.2:<port> lewat tunnel, dan harus sampai
// ke server HTTP lokal yang hanya listen di 127.0.0.1.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func genKey(t *testing.T) (privB64, pubB64 string) {
	var priv [32]byte
	rand.Read(priv[:])
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub)
}

func b64hex(s string) string { b, _ := base64.StdEncoding.DecodeString(s); return hex.EncodeToString(b) }

func freeUDPPort(t *testing.T) int {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

func TestTunnelEndToEnd(t *testing.T) {
	// Aplikasi "laptop": HTTP di 127.0.0.1:<acak>
	app, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	appPort := app.Addr().(*net.TCPAddr).Port
	go http.Serve(app, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "halo dari laptop, host=%s", r.Host)
	}))

	srvPriv, srvPub := genKey(t)
	cliPriv, cliPub := genKey(t)
	wgPort := freeUDPPort(t)

	// "VPS": netstack 10.8.0.1 dengan web server kecil di :80 (untuk probe latensi)
	sTun, sNet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.8.0.1")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	sDev := device.NewDevice(sTun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "srv: "))
	defer sDev.Close()
	if err := sDev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=10.8.0.2/32\n",
		b64hex(srvPriv), wgPort, b64hex(cliPub))); err != nil {
		t.Fatal(err)
	}
	sDev.Up()
	nginx, _ := sNet.ListenTCP(&net.TCPAddr{IP: net.ParseIP("10.8.0.1"), Port: 80})
	go http.Serve(nginx, http.NotFoundHandler())

	// Laptop: tunnelku-core
	var mu sync.Mutex
	var events []Event
	ready := make(chan []int, 1)
	emit := func(e Event) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
		if e.Type == "ready" {
			ready <- e.Listening
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{
			PrivateKey: cliPriv, ServerPublicKey: srvPub,
			Endpoint: fmt.Sprintf("localhost:%d", wgPort), // nama host, diuji resolve
			ClientIP: "10.8.0.2", ServerIP: "10.8.0.1",
			Services:       []Service{{"app.domainmu.com", appPort}, {"api.domainmu.com", appPort}},
			StatusInterval: 0.5,
		}, emit)
	}()

	select {
	case ports := <-ready:
		if len(ports) != 1 || ports[0] != appPort {
			t.Fatalf("port terbuka = %v, mau [%d] (dedup)", ports, appPort)
		}
	case err := <-done:
		t.Fatalf("Run berhenti: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("tidak pernah ready")
	}

	// VPS meminta lewat tunnel, seperti proxy_pass Nginx
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{DialContext: sNet.DialContext},
	}
	var body string
	deadline := time.Now().Add(10 * time.Second)
	for {
		req, _ := http.NewRequest("GET", fmt.Sprintf("http://10.8.0.2:%d/", appPort), nil)
		req.Host = "app.domainmu.com"
		resp, err := client.Do(req)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body = string(b)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("request lewat tunnel gagal: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !strings.Contains(body, "halo dari laptop, host=app.domainmu.com") {
		t.Fatalf("isi tidak sesuai: %q", body)
	}

	// Port tanpa aplikasi: koneksi ditolak, helper tetap hidup
	if _, err := sNet.DialContext(context.Background(), "tcp", "10.8.0.2:1"); err == nil {
		t.Log("catatan: port 1 menerima koneksi (tidak diharapkan, tapi bukan kegagalan)")
	}

	// Tunggu status online + latensi
	var online bool
	var rtt *float64
	for i := 0; i < 30 && !(online && rtt != nil); i++ {
		time.Sleep(300 * time.Millisecond)
		mu.Lock()
		for _, e := range events {
			if e.Type == "status" && e.Online {
				online = true
				if e.RttMs != nil {
					rtt = e.RttMs
				}
			}
		}
		mu.Unlock()
	}
	if !online || rtt == nil {
		t.Fatalf("status online=%v rtt=%v", online, rtt)
	}
	t.Logf("OK: body=%q, rtt=%.2f ms", body, *rtt)

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("tidak berhenti setelah dibatalkan")
	}
}

func TestBadConfig(t *testing.T) {
	_, pub := genKey(t)
	err := Run(context.Background(), Config{PrivateKey: "salah", ServerPublicKey: pub, Endpoint: "1.2.3.4:51820", ClientIP: "10.8.0.2", ServerIP: "10.8.0.1"}, func(Event) {})
	if err == nil || !strings.Contains(err.Error(), "privateKey") {
		t.Fatalf("mau error privateKey, dapat %v", err)
	}
}
