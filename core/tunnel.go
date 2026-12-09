// Package main: tunnelku-core, helper WireGuard (userspace/netstack) untuk TunnelKu.
//
// Tunnel berjalan sepenuhnya di dalam proses ini: tidak membuat interface
// jaringan, tidak mengubah route/DNS laptop, dan tidak butuh hak admin.
// VPS mengakses laptop di ClientIP:port lewat WireGuard, lalu helper ini
// meneruskan koneksi ke aplikasi di 127.0.0.1:port (atau [::1]:port).
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type Service struct {
	Domain string `json:"domain"`
	Port   int    `json:"port"`
}

type Config struct {
	PrivateKey      string    `json:"privateKey"`
	ServerPublicKey string    `json:"serverPublicKey"`
	Endpoint        string    `json:"endpoint"` // "vpn.domainmu.com:51820" atau "203.0.113.10:51820"
	ClientIP        string    `json:"clientIp"` // "10.8.0.2"
	ServerIP        string    `json:"serverIp"` // "10.8.0.1"
	Services        []Service `json:"services"`
	MTU             int       `json:"mtu"`            // bawaan 1420
	StatusInterval  float64   `json:"statusInterval"` // detik, bawaan 3
	ProbePort       int       `json:"probePort"`      // port TCP di VPS untuk ukur latensi, bawaan 80
	LocalHost       string    `json:"localHost"`      // bawaan 127.0.0.1 (cadangan otomatis ke ::1)

	// Khusus mode full-tunnel (lihat RunFullTunnel): butuh TUN asli + hak admin.
	FullTunnel     bool   `json:"fullTunnel"`
	NetworkService string `json:"networkService"` // nama service macOS aktif (mis. "Wi-Fi"), buat setting DNS

	// Khusus mode tunsocks (lihat RunTunSocks): full-tunnel di atas TCP, untuk
	// jaringan yang memblokir UDP sehingga WireGuard tidak mungkin dipakai.
	TunSocks   bool     `json:"tunSocks"`
	SocksProxy string   `json:"socksProxy"` // "127.0.0.1:1080", dibuka SSH oleh aplikasi
	TunIP      string   `json:"tunIp"`      // alamat interface utun, mis. "10.9.0.2"
	ExcludeIPs []string `json:"excludeIps"` // IP VPS: harus lewat gateway asli, bukan tunnel
	DNSServers []string `json:"dnsServers"` // resolver yang dipasang ke macOS saat tunnel aktif
	// Jaringan yang TIDAK dilewatkan tunnel (tetap lewat jalur asli). Kosong =
	// pakai daftar bawaan: seluruh rentang IP privat/lokal.
	BypassCIDRs []string `json:"bypassCidrs"`
	// Domain yang TIDAK dilewatkan tunnel, beserta seluruh subdomainnya (mis.
	// sistem internal kantor). Lihat splittunnel.go untuk cara kerjanya.
	BypassDomains []string `json:"bypassDomains"`
	// Berhenti saat stdin ditutup. Dipakai mode tunsocks yang dijalankan lewat
	// `sudo` dengan pipa hidup ke aplikasi: aplikasi tutup = tunnel ikut dibongkar,
	// jadi routing tidak pernah tertinggal menunjuk tunnel yang sudah mati.
	StdinControl bool `json:"stdinControl"`
}

// Event dikirim ke aplikasi sebagai satu baris JSON.
type Event struct {
	Type        string   `json:"type"` // log | ready | status | fatal | stopped
	Level       string   `json:"level,omitempty"`
	Msg         string   `json:"msg,omitempty"`
	Listening   []int    `json:"listening,omitempty"`
	Handshake   int64    `json:"handshake,omitempty"` // unix detik, 0 = belum pernah
	Rx          int64    `json:"rx,omitempty"`
	Tx          int64    `json:"tx,omitempty"`
	Endpoint    string   `json:"endpoint,omitempty"`
	RttMs       *float64 `json:"rttMs,omitempty"`
	ActiveConns int64    `json:"activeConns,omitempty"`
	Online      bool     `json:"online,omitempty"`
	// PID proses helper ini sendiri. Dikirim bersama "ready" supaya aplikasi bisa
	// mencatatnya: yang terlihat dari sisi aplikasi cuma PID `sudo`, bukan PID helper.
	Pid int `json:"pid,omitempty"`
	// Berapa kali berturut-turut uji kesehatan SOCKS gagal (mode tunsocks). Dipakai
	// aplikasi untuk menyambung ulang SSH sebelum helper menyerah dan membongkar
	// tunnel - lihat maxSocksDown di RunTunSocks.
	SocksDown int64  `json:"socksDown,omitempty"`
	Iface     string `json:"iface,omitempty"` // nama interface TUN (mode full-tunnel)
}

type Emitter func(Event)

func keyToHex(name, b64 string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("%s tidak valid (harus base64 32 byte)", name)
	}
	return hex.EncodeToString(b), nil
}

func (c *Config) normalize() error {
	if c.MTU == 0 {
		c.MTU = 1420
	}
	if c.StatusInterval <= 0 {
		c.StatusInterval = 3
	}
	if c.ProbePort == 0 {
		c.ProbePort = 80
	}
	if c.LocalHost == "" {
		c.LocalHost = "127.0.0.1"
	}
	if _, err := netip.ParseAddr(c.ClientIP); err != nil {
		return fmt.Errorf("clientIp tidak valid: %q", c.ClientIP)
	}
	if _, err := netip.ParseAddr(c.ServerIP); err != nil {
		return fmt.Errorf("serverIp tidak valid: %q", c.ServerIP)
	}
	if _, _, err := net.SplitHostPort(c.Endpoint); err != nil {
		return fmt.Errorf("endpoint harus host:port, dapat %q", c.Endpoint)
	}
	for _, s := range c.Services {
		if s.Port < 1 || s.Port > 65535 {
			return fmt.Errorf("port layanan %s tidak valid: %d", s.Domain, s.Port)
		}
	}
	return nil
}

// Port unik dari daftar layanan (beberapa domain boleh ke port yang sama).
func (c *Config) ports() []int {
	seen := map[int]bool{}
	var out []int
	for _, s := range c.Services {
		if !seen[s.Port] {
			seen[s.Port] = true
			out = append(out, s.Port)
		}
	}
	return out
}

func resolveEndpoint(ep string) (string, error) {
	host, port, _ := net.SplitHostPort(ep)
	if ip, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(ip, mustPort(port)).String(), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("gagal mencari alamat %s: %v", host, err)
	}
	pick := ips[0]
	for _, ip := range ips { // utamakan IPv4
		if ip.Is4() || ip.Is4In6() {
			pick = ip.Unmap()
			break
		}
	}
	return netip.AddrPortFrom(pick, mustPort(port)).String(), nil
}

func mustPort(p string) uint16 {
	n, _ := strconv.Atoi(p)
	return uint16(n)
}

type peerStats struct {
	handshake int64
	rx, tx    int64
	endpoint  string
}

func readStats(dev *device.Device) peerStats {
	var st peerStats
	raw, err := dev.IpcGet()
	if err != nil {
		return st
	}
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "last_handshake_time_sec":
			st.handshake, _ = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			st.rx, _ = strconv.ParseInt(v, 10, 64)
		case "tx_bytes":
			st.tx, _ = strconv.ParseInt(v, 10, 64)
		case "endpoint":
			st.endpoint = v
		}
	}
	return st
}

// Run menjalankan tunnel sampai ctx dibatalkan.
func Run(ctx context.Context, cfg Config, emit Emitter) error {
	if err := cfg.normalize(); err != nil {
		return err
	}
	privHex, err := keyToHex("privateKey", cfg.PrivateKey)
	if err != nil {
		return err
	}
	pubHex, err := keyToHex("serverPublicKey", cfg.ServerPublicKey)
	if err != nil {
		return err
	}
	endpoint, err := resolveEndpoint(cfg.Endpoint)
	if err != nil {
		return err
	}

	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(cfg.ClientIP)}, nil, cfg.MTU)
	if err != nil {
		return fmt.Errorf("gagal membuat netstack: %w", err)
	}
	logger := &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf: func(f string, a ...any) {
			emit(Event{Type: "log", Level: "warn", Msg: "wireguard: " + fmt.Sprintf(f, a...)})
		},
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)
	defer dev.Close()

	uapi := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=%s/32\npersistent_keepalive_interval=25\n",
		privHex, pubHex, endpoint, cfg.ServerIP)
	if err := dev.IpcSet(uapi); err != nil {
		return fmt.Errorf("konfigurasi WireGuard ditolak: %w", err)
	}
	if err := dev.Up(); err != nil {
		return fmt.Errorf("gagal menyalakan WireGuard: %w", err)
	}
	emit(Event{Type: "log", Level: "info", Msg: fmt.Sprintf("WireGuard aktif, endpoint %s (%s)", cfg.Endpoint, endpoint)})

	var active atomic.Int64
	var wg sync.WaitGroup
	var listeners []net.Listener
	var listening []int
	clientIP := net.ParseIP(cfg.ClientIP)

	for _, port := range cfg.ports() {
		ln, err := tnet.ListenTCP(&net.TCPAddr{IP: clientIP, Port: port})
		if err != nil {
			emit(Event{Type: "log", Level: "error", Msg: fmt.Sprintf("tidak bisa membuka port %d di tunnel: %v", port, err)})
			continue
		}
		listeners = append(listeners, ln)
		listening = append(listening, port)
		wg.Add(1)
		go func(ln net.Listener, port int) {
			defer wg.Done()
			serve(ctx, ln, cfg.LocalHost, port, &active, emit)
		}(ln, port)
	}
	emit(Event{Type: "ready", Listening: listening})

	// Status berkala + cek endpoint ulang bila VPS berganti IP
	interval := time.Duration(cfg.StatusInterval * float64(time.Second))
	tick := time.NewTicker(interval)
	defer tick.Stop()
	var rtt *float64
	var lastProbe, lastResolve time.Time
	probeAddr := net.JoinHostPort(cfg.ServerIP, strconv.Itoa(cfg.ProbePort))

	report := func() {
		st := readStats(dev)
		now := time.Now()
		online := st.handshake > 0 && now.Unix()-st.handshake < 180
		if online && now.Sub(lastProbe) >= 10*time.Second {
			lastProbe = now
			rtt = probe(ctx, tnet, probeAddr)
		} else if !online {
			rtt = nil
		}
		// Tidak ada handshake > 3 menit dan endpoint berupa nama domain: cari ulang alamatnya
		if !online && now.Sub(lastResolve) >= 60*time.Second {
			lastResolve = now
			if fresh, err := resolveEndpoint(cfg.Endpoint); err == nil && fresh != endpoint {
				if err := dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", pubHex, fresh)); err == nil {
					emit(Event{Type: "log", Level: "info", Msg: fmt.Sprintf("Alamat VPS berubah: %s -> %s", endpoint, fresh)})
					endpoint = fresh
				}
			}
		}
		emit(Event{Type: "status", Handshake: st.handshake, Rx: st.rx, Tx: st.tx, Endpoint: st.endpoint,
			RttMs: rtt, ActiveConns: active.Load(), Online: online})
	}

	report()
	for {
		select {
		case <-ctx.Done():
			for _, ln := range listeners {
				ln.Close()
			}
			wg.Wait()
			return nil
		case <-tick.C:
			report()
		}
	}
}

func probe(ctx context.Context, tnet *netstack.Net, addr string) *float64 {
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := tnet.DialContext(c, "tcp", addr)
	if err != nil {
		return nil
	}
	conn.Close()
	ms := float64(time.Since(start).Microseconds()) / 1000
	return &ms
}

func serve(ctx context.Context, ln net.Listener, localHost string, port int, active *atomic.Int64, emit Emitter) {
	warned := false
	for {
		in, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go func() {
			out, err := dialLocal(localHost, port)
			if err != nil {
				in.Close()
				if !warned {
					warned = true
					emit(Event{Type: "log", Level: "warn", Msg: fmt.Sprintf("Ada permintaan ke port %d, tetapi aplikasi di laptop belum jalan", port)})
				}
				return
			}
			warned = false
			active.Add(1)
			defer active.Add(-1)
			pipe(in, out)
		}()
	}
}

func dialLocal(host string, port int) (net.Conn, error) {
	addrs := []string{net.JoinHostPort(host, strconv.Itoa(port))}
	if host == "127.0.0.1" { // banyak dev server modern hanya listen di ::1 (localhost IPv6)
		addrs = append(addrs, net.JoinHostPort("::1", strconv.Itoa(port)))
	}
	var lastErr error
	for _, a := range addrs {
		c, err := net.DialTimeout("tcp", a, 3*time.Second)
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

type closeWriter interface{ CloseWrite() error }

// pipe menyalin data dua arah dan menutup kedua sisi dengan rapi.
func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if cw, ok := dst.(closeWriter); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	// Satu arah selesai: beri waktu sisi lain menyelesaikan, lalu tutup paksa
	deadline := time.Now().Add(60 * time.Second)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	<-done
	a.Close()
	b.Close()
}

// --- Mode full-tunnel: semua trafik internet laptop lewat VPS ---
//
// Berbeda dari Run() (netstack, tanpa admin, cuma buka port layanan tertentu),
// fungsi ini membuat interface TUN asli (utun) supaya macOS mengirim SEMUA
// paket IP lewat WireGuard - persis seperti VPN biasa (WARP, dll). Karena itu
// perlu root: bikin utun, ubah default route, dan (opsional) DNS sistem.
// Proses ini harus dijalankan dengan hak admin oleh pemanggil (lib/fullTunnelVpn.js).
func RunFullTunnel(ctx context.Context, cfg Config, emit Emitter) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("mode full-tunnel cuma didukung di macOS")
	}
	if err := cfg.normalize(); err != nil {
		return err
	}
	privHex, err := keyToHex("privateKey", cfg.PrivateKey)
	if err != nil {
		return err
	}
	pubHex, err := keyToHex("serverPublicKey", cfg.ServerPublicKey)
	if err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(cfg.Endpoint)
	if err != nil {
		return fmt.Errorf("endpoint harus host:port, dapat %q", cfg.Endpoint)
	}
	candidates, err := resolveEndpointCandidates(host, port)
	if err != nil {
		return err
	}

	origGw, origIface, err := defaultRoute()
	if err != nil {
		return fmt.Errorf("gagal membaca default route: %w", err)
	}
	emit(Event{Type: "log", Level: "info", Msg: fmt.Sprintf("Default route sekarang: %s lewat %s", origGw, origIface)})
	if out, rerr := exec.Command("netstat", "-rn", "-f", "inet").CombinedOutput(); rerr == nil {
		emit(Event{Type: "log", Level: "info", Msg: "Tabel rute IPv4 sebelum diubah:\n" + strings.TrimSpace(string(out))})
	}

	tunDev, err := tun.CreateTUN("utun", cfg.MTU)
	if err != nil {
		return fmt.Errorf("gagal membuat TUN device (butuh hak admin): %w", err)
	}
	name, err := tunDev.Name()
	if err != nil || name == "" {
		tunDev.Close()
		return fmt.Errorf("gagal membaca nama interface TUN: %w", err)
	}

	teardown := func() {
		runQuiet("route", "delete", "-net", "0.0.0.0/1", "-interface", name)
		runQuiet("route", "delete", "-net", "128.0.0.0/1", "-interface", name)
		for _, ep := range candidates {
			if h, _, splitErr := net.SplitHostPort(ep); splitErr == nil {
				runQuiet("route", "delete", "-host", h)
			}
		}
		if cfg.NetworkService != "" {
			runQuiet("networksetup", "-setdnsservers", cfg.NetworkService, "Empty")
		}
	}

	// PENTING: seluruh pengaturan jaringan (IP interface, rute pengecualian VPS,
	// override 0.0.0.0/1+128.0.0.0/1, DNS) harus SELESAI dulu sebelum WireGuard
	// dinyalakan (dev.Up()). Kalau tabel rute masih berubah-ubah SAAT socket
	// WireGuard sudah aktif mencoba handshake, pemilihan interface/sumbernya
	// bisa salah ambil (menghasilkan "can't assign requested address" atau
	// "no route to host") - jadi tabel rute harus sudah final duluan.

	// Rute host VPS lewat gateway lama dulu, supaya paket WireGuard sendiri
	// tidak ikut masuk ke default route baru (hindari loop).
	for _, ep := range candidates {
		if h, _, splitErr := net.SplitHostPort(ep); splitErr == nil {
			if err := run("route", "add", "-host", h, origGw); err != nil {
				emit(Event{Type: "log", Level: "warn", Msg: fmt.Sprintf("Gagal menambah rute host %s: %v", h, err)})
			} else {
				emit(Event{Type: "log", Level: "info", Msg: fmt.Sprintf("Rute pengecualian ditambahkan: %s lewat %s", h, origGw)})
			}
		}
	}

	if err := run("ifconfig", name, "inet", cfg.ClientIP, cfg.ClientIP, "netmask", "255.255.255.255", "up"); err != nil {
		teardown()
		tunDev.Close()
		return fmt.Errorf("gagal mengatur IP interface %s: %w", name, err)
	}
	if err := run("route", "add", "-net", "0.0.0.0/1", "-interface", name); err != nil {
		teardown()
		tunDev.Close()
		return fmt.Errorf("gagal menambah rute 0.0.0.0/1: %w", err)
	}
	if err := run("route", "add", "-net", "128.0.0.0/1", "-interface", name); err != nil {
		teardown()
		tunDev.Close()
		return fmt.Errorf("gagal menambah rute 128.0.0.0/1: %w", err)
	}
	for _, ep := range candidates {
		if h, _, splitErr := net.SplitHostPort(ep); splitErr == nil {
			if out, rerr := exec.Command("route", "-n", "get", h).CombinedOutput(); rerr == nil {
				emit(Event{Type: "log", Level: "info", Msg: fmt.Sprintf("Rute final ke %s (sebelum WireGuard dinyalakan) =>\n%s", h, strings.TrimSpace(string(out)))})
			}
		}
	}
	if cfg.NetworkService != "" {
		if err := run("networksetup", "-setdnsservers", cfg.NetworkService, "1.1.1.1", "1.0.0.1"); err != nil {
			emit(Event{Type: "log", Level: "warn", Msg: fmt.Sprintf("Gagal mengatur DNS: %v", err)})
		}
	}

	// Sekarang tabel rute sudah final - baru nyalakan WireGuard.
	logger := &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf: func(f string, a ...any) {
			emit(Event{Type: "log", Level: "warn", Msg: "wireguard: " + fmt.Sprintf(f, a...)})
		},
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)
	defer func() {
		dev.Close()
		teardown()
	}()

	endpoint := candidates[0]
	uapi := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\npersistent_keepalive_interval=25\n",
		privHex, pubHex, endpoint)
	if err := dev.IpcSet(uapi); err != nil {
		return fmt.Errorf("konfigurasi WireGuard ditolak: %w", err)
	}
	if err := dev.Up(); err != nil {
		return fmt.Errorf("gagal menyalakan WireGuard: %w", err)
	}

	emit(Event{Type: "log", Level: "info", Msg: fmt.Sprintf("Full-tunnel aktif di %s, semua trafik internet lewat VPS (endpoint %s)", name, endpoint)})
	emit(Event{Type: "ready", Iface: name})

	interval := time.Duration(cfg.StatusInterval * float64(time.Second))
	tick := time.NewTicker(interval)
	defer tick.Stop()

	candIdx := 0
	lastSwitch := time.Now()
	report := func() {
		st := readStats(dev)
		online := st.handshake > 0 && time.Now().Unix()-st.handshake < 180
		// Belum pernah handshake dan ada alamat lain (mis. jaringan ini cuma IPv6/NAT64
		// dan alamat IPv4 VPS tidak terjangkau): coba alamat lain tiap beberapa detik.
		if st.handshake == 0 && len(candidates) > 1 && time.Since(lastSwitch) >= 6*time.Second {
			candIdx = (candIdx + 1) % len(candidates)
			next := candidates[candIdx]
			lastSwitch = time.Now()
			if next != endpoint {
				if err := dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", pubHex, next)); err == nil {
					emit(Event{Type: "log", Level: "info", Msg: fmt.Sprintf("Belum ada handshake, coba alamat lain: %s", next)})
					endpoint = next
				}
			}
		}
		emit(Event{Type: "status", Handshake: st.handshake, Rx: st.rx, Tx: st.tx, Endpoint: st.endpoint, Online: online})
	}

	report()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			report()
		}
	}
}

func resolveEndpointCandidates(host, port string) ([]string, error) {
	p := mustPort(port)
	if ip, err := netip.ParseAddr(host); err == nil {
		return []string{netip.AddrPortFrom(ip, p).String()}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("gagal mencari alamat %s: %v", host, err)
	}
	var v4, v6 []netip.Addr
	for _, ip := range ips {
		if ip.Is4() || ip.Is4In6() {
			v4 = append(v4, ip.Unmap())
		} else {
			v6 = append(v6, ip)
		}
	}
	var out []string
	for _, ip := range append(v4, v6...) {
		out = append(out, netip.AddrPortFrom(ip, p).String())
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("tidak ada alamat untuk %s", host)
	}
	return out, nil
}

// defaultRoute membaca gateway & interface default route saat ini, sebelum diubah -
// supaya trafik ke VPS sendiri bisa dikecualikan dari tunnel (hindari loop).
func defaultRoute() (gateway, iface string, err error) {
	out, err := exec.Command("route", "-n", "get", "default").CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("%s: %w", strings.TrimSpace(string(out)), err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if g, ok := strings.CutPrefix(line, "gateway:"); ok {
			gateway = strings.TrimSpace(g)
		}
		if i, ok := strings.CutPrefix(line, "interface:"); ok {
			iface = strings.TrimSpace(i)
		}
	}
	if gateway == "" || iface == "" {
		return "", "", fmt.Errorf("tidak menemukan default route")
	}
	return gateway, iface, nil
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
}

// runQuiet dipakai saat bersih-bersih (stop/crash): kegagalan diabaikan, karena
// state yang mau dihapus mungkin sudah tidak ada.
func runQuiet(name string, args ...string) {
	exec.Command(name, args...).Run()
}
