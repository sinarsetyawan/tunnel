package main

// Jalur VPN: semua trafik laptop lewat VPS di atas TCP 443.
//
// Dua lapis:
//   1. SSH ke VPS lewat TCP 443 (sslh) membuka SOCKS lokal. Tanpa hak admin.
//   2. Helper tunnelku-core mode "tunsocks" sebagai root (sudo -n): membuat utun,
//      mengarahkan seluruh trafik ke situ, lalu menyalurkan tiap koneksi lewat SOCKS.
//
// Menutup stdin helper = helper membongkar routing sendiri lalu keluar, jadi routing
// tidak pernah tertinggal kalau aplikasi ditutup atau crash.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const tunIP = "10.9.0.2"

// Jaringan yang TIDAK boleh lewat tunnel; harus sama dengan defaultBypassCIDRs di
// core/tun2socks.go (dijaga tes).
var privateCIDRs = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"}

// Percobaan pertama langsung: putus paling sering karena koneksi di-reset jaringan,
// dan VPS-nya sendiri masih siap menerima. Jeda baru dipakai kalau itu gagal.
var reconnectDelays = []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}

const (
	stallTicks        = 2                // uji kesehatan gagal berturut-turut sebelum ssh dibunuh
	stallKillCooldown = 30 * time.Second // supaya satu kali mampet tidak membunuh ssh berkali-kali
)

// Target: ke mana & sebagai siapa SSH tersambung (lihat tunnelTarget di access.go).
type Target struct {
	Host string `json:"host"`
	User string `json:"user"`
	Key  string `json:"key"`
	Cert string `json:"cert"`
	Via  string `json:"via"` // "sertifikat" | "root"

	Email    string `json:"-"` // pemilik sertifikat; kosong = akses root
	PrevHost string `json:"-"` // dicoba kalau Host gagal (lihat hostsync.go)
}

type TunSocks struct {
	mu            sync.Mutex
	log           *Logger
	cfg           *Config
	target        Target
	wanted        bool
	reconnecting  bool
	ssh           *exec.Cmd
	core          *exec.Cmd
	coreStdin     io.WriteCloser
	coreDone      chan struct{}
	corePid       int
	iface         string
	status        map[string]any
	lastStallKill time.Time
	// IPv4 VPS, di-resolve sekali saat Start. ssh tersambung ke alamat ini dan
	// helper memasang rute pengecualian untuk alamat yang SAMA - lihat startSSH.
	hostIPs []string
}

func stateFile() string { return filepath.Join(configDir(), "tunsocks.state.json") }

func readState() map[string]any {
	b, err := os.ReadFile(stateFile())
	if err != nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return m
}
func clearState() { _ = os.Remove(stateFile()) }
func writeState(s map[string]any) {
	_ = os.MkdirAll(configDir(), 0o700)
	b, _ := json.Marshal(s)
	_ = os.WriteFile(stateFile(), b, 0o600)
}

// Saat aplikasi start: state tertinggal = sesi sebelumnya mati tanpa sempat
// membongkar routing (force quit, listrik mati).
func recoverStaleState(log *Logger) {
	st := readState()
	if st == nil {
		return
	}
	log.Log("Sesi sebelumnya tidak berhenti dengan rapi, membersihkan sisa pengaturan jaringan…")
	if err := privCleanup(st, log); err != nil {
		log.Log("Gagal membersihkan sisa pengaturan jaringan: %v. Kalau internet tersendat, set DNS & jaringan macOS ke otomatis secara manual.", err)
	}
	clearState()
}

func (t *TunSocks) Running() bool { t.mu.Lock(); defer t.mu.Unlock(); return t.core != nil }
func (t *TunSocks) Wanted() bool  { t.mu.Lock(); defer t.mu.Unlock(); return t.wanted }

func (t *TunSocks) Start(cfg *Config, log *Logger, target Target) error {
	t.mu.Lock()
	if t.wanted {
		t.mu.Unlock()
		return nil
	}
	t.wanted, t.log, t.cfg, t.target = true, log, cfg, target
	t.mu.Unlock()

	fail := func(err error) error {
		t.mu.Lock()
		t.wanted = false
		t.mu.Unlock()
		t.cleanup()
		return err
	}
	st := privStatus()
	if !st.Ready {
		if st.Installed && !st.UpToDate {
			return fail(errors.New(privHintOutdated))
		}
		return fail(errors.New(privHintMissing))
	}
	// Gagal di sini belum fatal: ssh me-resolve namanya sendiri, dan startCore
	// mencoba lagi setelah ssh tersambung (perilaku lama).
	t.mu.Lock()
	t.hostIPs = resolveIPv4(target.Host)
	t.mu.Unlock()
	err := t.startSSH()
	if err != nil && target.PrevHost != "" && t.Wanted() {
		log.Log("Alamat VPS baru %s belum bisa dipakai: %v. Mencoba alamat sebelumnya, %s…", target.Host, err, target.PrevHost)
		target.Host, target.PrevHost = target.PrevHost, ""
		ips := resolveIPv4(target.Host)
		t.mu.Lock()
		t.target, t.hostIPs = target, ips
		t.mu.Unlock()
		err = t.startSSH()
	}
	if err != nil {
		return fail(err)
	}
	if err := t.startCore(cfg); err != nil {
		return fail(err)
	}
	t.mu.Lock()
	iface := t.iface
	t.mu.Unlock()
	if iface == "" {
		iface = "utun"
	}
	log.Log("Full-tunnel aktif di %s: semua trafik laptop lewat %s.", iface, target.Host)
	return nil
}

func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	if err == nil {
		return 0
	}
	return -1
}

// sshHostArgs: ssh disambungkan ke IP yang sudah di-resolve (HostName), bukan
// me-resolve nama host sendiri, dengan kunci host tetap dicatat atas nama aslinya
// (HostKeyAlias, format known_hosts "[host]:port") dan blok Host di ~/.ssh/config
// tetap cocok karena nama di argumen terakhir tidak berubah.
//
// Dua alasan, keduanya paling terasa di Windows:
//   - Saat sambung ulang, tunnel masih menyala dan DNS sistem menunjuk adapter
//     TunnelKu (metrik 0) yang lewat SOCKS - padahal SOCKS-nya sedang mati karena
//     ssh-nya putus. Resolusi nama menunggu timeout dulu sebelum ssh bisa mulai.
//   - Kalau ssh memilih IP lain daripada yang dikecualikan helper (DNS
//     round-robin, jawaban berbeda lewat VPS), koneksi ssh masuk ke tunnel yang
//     dibawanya sendiri dan berputar-putar.
func sshHostArgs(host string, ips []string) []string {
	if len(ips) == 0 || reIPv4.MatchString(host) {
		return nil
	}
	alias := host
	if bypassPort != 22 {
		alias = fmt.Sprintf("[%s]:%d", host, bypassPort)
	}
	return []string{"-o", "HostName=" + ips[0], "-o", "HostKeyAlias=" + alias}
}

// Lapis 1: SSH -L yang membuka SOCKS lokal.
func (t *TunSocks) startSSH() error {
	t.mu.Lock()
	tg := t.target
	ips := t.hostIPs
	t.mu.Unlock()
	if tg.Host == "" {
		return errors.New("Alamat VPS belum ada.")
	}
	// Nama VPS di-proxy Cloudflare: SSH lewat WebSocket (wsssh.go), ssh ke relay lokal.
	port, hostArgs, mode := bypassPort, sshHostArgs(tg.Host, ips), "SSH langsung"
	stopRelay := func() {}
	if lp, stop, ok, err := openCloudflareRelay(tg.Host, ips); err != nil {
		return err
	} else if ok {
		port, hostArgs, mode, stopRelay = lp, sshRelayArgs(tg.Host), "lewat Cloudflare", stop
	}

	// Urutan awal "-p .. -L .. -N" jangan diubah: killStray mencari ssh sisa sesi
	// lama dengan pola baris perintah ini.
	args := []string{
		"-p", fmt.Sprint(port),
		"-L", fmt.Sprintf("%d:127.0.0.1:%d", socksPort, remoteSocksPort), "-N",
	}
	args = append(args, hostArgs...)
	args = append(args,
		"-o", "BatchMode=yes",
		"-o", "ExitOnForwardFailure=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=6",
		"-o", "TCPKeepAlive=yes",
		// Bawaan ssh menandai paket "lowdelay"; sebagian jaringan kantor memperlakukannya
		// khusus (antrean kecil), padahal jalur ini mengangkut seluruh trafik laptop.
		"-o", "IPQoS=throughput",
	)
	if key := expandHome(tg.Key); key != "" {
		// IdentitiesOnly: jangan coba kunci ssh-agent dulu (MaxAuthTries).
		args = append(args, "-i", key, "-o", "IdentitiesOnly=yes")
	}
	if tg.Cert != "" {
		args = append(args, "-o", "CertificateFile="+tg.Cert)
	}
	args = append(args, tg.User+"@"+tg.Host)

	cmd := newCmd("ssh", args...)
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		stopRelay()
		return fmt.Errorf("Tidak bisa menjalankan ssh: %v", err)
	}
	var announced atomic.Value // domain dari banner sshd
	go readLines(stderr, func(s string) {
		if h, ok := parseHostBanner(s); ok {
			announced.Store(h)
			return
		}
		t.log.Log("%s", s)
	})
	t.mu.Lock()
	t.ssh = cmd
	t.mu.Unlock()

	exited := make(chan int, 1)
	go func() {
		code := exitCode(cmd.Wait())
		stopRelay()
		exited <- code
	}()

	// Tunggu SOCKS benar-benar melayani, bukan sekadar proses ssh hidup.
	for i := 0; i < 30; i++ {
		select {
		case code := <-exited:
			t.clearSSH(cmd)
			return fmt.Errorf("ssh keluar (kode %d). Cek koneksi ke %s:%d.", code, tg.Host, bypassPort)
		case <-time.After(500 * time.Millisecond):
		}
		if socksHealthy(5 * time.Second) {
			t.log.Log("SOCKS lewat SSH siap di 127.0.0.1:%d (via %s@%s:%d, %s, %s).", socksPort, tg.User, tg.Host, bypassPort, tg.Via, mode)
			h, _ := announced.Load().(string)
			syncHost(tg, h, t.log)
			go func() {
				code := <-exited
				t.clearSSH(cmd)
				if t.Wanted() {
					t.onSSHLost(code)
				}
			}()
			return nil
		}
	}
	// ssh masih hidup (yang gagal forwarding-nya) dan memegang port SOCKS: bunuh,
	// kalau tidak percobaan berikutnya gagal mengikat port yang sama.
	stopProc(cmd.Process)
	<-exited
	t.clearSSH(cmd)
	return errors.New("SOCKS lewat SSH tidak siap dalam 15 detik.")
}

func (t *TunSocks) clearSSH(cmd *exec.Cmd) {
	t.mu.Lock()
	if t.ssh == cmd {
		t.ssh = nil
	}
	t.mu.Unlock()
}

// SSH mati paling sering karena laptop pindah jaringan, bukan VPS-nya. Disambung
// ulang dulu; tunnel baru dibongkar kalau semua percobaan gagal.
func (t *TunSocks) onSSHLost(code int) {
	t.mu.Lock()
	if t.reconnecting {
		t.mu.Unlock()
		return
	}
	t.reconnecting = true
	t.mu.Unlock()
	defer func() { t.mu.Lock(); t.reconnecting = false; t.mu.Unlock() }()

	t.log.Log("Koneksi SSH ke VPS terputus (kode %d). Mencoba menyambung ulang…", code)
	for i, d := range reconnectDelays {
		time.Sleep(d)
		t.mu.Lock()
		ok := t.wanted && t.core != nil
		t.mu.Unlock()
		if !ok {
			return // helper sudah mati duluan: tidak ada gunanya
		}
		if err := t.startSSH(); err == nil {
			t.log.Log("SSH ke VPS tersambung ulang (percobaan %d). Full-tunnel lanjut jalan.", i+1)
			return
		} else {
			t.log.Log("Percobaan sambung ulang %d/%d gagal: %v", i+1, len(reconnectDelays), err)
		}
	}
	if !t.Wanted() {
		return
	}
	t.log.Log("Gagal menyambung ulang ke VPS. Mematikan full-tunnel supaya internet kembali normal…")
	t.mu.Lock()
	t.wanted = false
	t.mu.Unlock()
	t.cleanup()
	t.log.Log("Full-tunnel TCP dimatikan. Nyalakan lagi dari aplikasi kalau mau mencoba ulang.")
}

func resolveIPv4(host string) []string {
	if reIPv4.MatchString(host) {
		return []string{host}
	}
	// Resolver sistem (sama dengan ssh): aman di hotspot yang DNS-nya IPv6 link-local.
	// Dicoba beberapa kali: kegagalan sesaat sering terjadi tepat setelah pindah
	// jaringan atau saat VPN lain (mis. Cloudflare WARP) sedang menyambung.
	var ips []net.IP
	var err error
	for i := 0; i < 3; i++ {
		if i > 0 {
			time.Sleep(time.Second)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ips, err = net.DefaultResolver.LookupIP(ctx, "ip4", host)
		cancel()
		if err == nil && len(ips) > 0 {
			break
		}
	}
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, ip := range ips {
		if s := ip.String(); !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Lapis 2: helper tunnelku-core mode tunsocks, root lewat sudo -n.
func (t *TunSocks) startCore(cfg *Config) error {
	networkService, err := activeServiceName()
	if err != nil {
		return err
	}
	t.mu.Lock()
	host := t.target.Host
	excludeIPs := t.hostIPs // harus sama dengan alamat yang dipakai ssh
	t.mu.Unlock()
	if len(excludeIPs) == 0 {
		excludeIPs = resolveIPv4(host)
		t.mu.Lock()
		t.hostIPs = excludeIPs // sambung ulang ssh berikutnya memakai IP ini
		t.mu.Unlock()
	}
	if len(excludeIPs) == 0 {
		return fmt.Errorf("Tidak bisa menemukan alamat IP dari %s.", host)
	}
	coreCfg := map[string]any{
		"tunSocks":       true,
		"stdinControl":   true,
		"socksProxy":     fmt.Sprintf("127.0.0.1:%d", socksPort),
		"tunIp":          tunIP,
		"excludeIps":     excludeIPs,
		"bypassDomains":  cfg.BrowsingVPN.BypassDomains,
		"bypassCidrs":    append(append([]string{}, privateCIDRs...), cfg.BrowsingVPN.BypassCidrs...),
		"networkService": networkService,
		// Wajib ada supaya lolos validasi Config di helper, walau tidak dipakai di mode ini.
		"privateKey": "", "serverPublicKey": "", "endpoint": host + ":51820",
		"clientIp": "10.8.0.2", "serverIp": "10.8.0.1",
		"mtu": 1500, "statusInterval": 3,
	}

	cmd := spawnHelper()
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("Tidak bisa menjalankan helper: %v", err)
	}
	done := make(chan struct{})
	ready := make(chan struct{}, 1)
	failed := make(chan error, 1)
	var lastFatal string
	var fatalMu sync.Mutex

	t.mu.Lock()
	t.core, t.coreStdin, t.coreDone = cmd, stdin, done
	t.mu.Unlock()

	go readLines(stderr, func(s string) { t.log.Log("%s", s) })
	go readJSONLines(stdout, func(ev map[string]any) {
		switch ev["type"] {
		case "log":
			t.log.Log("%v", ev["msg"])
		case "ready":
			iface, _ := ev["iface"].(string)
			pid, _ := ev["pid"].(float64)
			t.mu.Lock()
			t.iface, t.corePid = iface, int(pid)
			t.mu.Unlock()
			writeState(map[string]any{"pid": int(pid), "iface": iface, "networkService": networkService})
			select {
			case ready <- struct{}{}:
			default:
			}
		case "status":
			t.onStatus(ev)
		case "fatal":
			msg := fmt.Sprint(ev["msg"])
			fatalMu.Lock()
			lastFatal = msg
			fatalMu.Unlock()
			t.log.Log("Full-tunnel TCP: %s", msg)
		}
	}, func(s string) { t.log.Log("%s", s) })

	go func() {
		code := exitCode(cmd.Wait())
		t.mu.Lock()
		if t.core == cmd {
			t.core, t.coreStdin, t.corePid, t.iface, t.status = nil, nil, 0, "", nil
		}
		wasWanted := t.wanted
		ssh := t.ssh
		if wasWanted {
			t.wanted = false
			t.ssh = nil
		}
		t.mu.Unlock()
		clearState()
		fatalMu.Lock()
		msg := lastFatal
		fatalMu.Unlock()
		if msg == "" {
			msg = fmt.Sprintf("Helper berhenti (kode %d).", code)
		}
		failed <- errors.New(msg)
		close(done)
		if wasWanted {
			t.log.Log("Full-tunnel TCP berhenti tiba-tiba. Nyalakan lagi dari aplikasi.")
			if ssh != nil && ssh.Process != nil {
				stopProc(ssh.Process)
			}
		}
	}()

	b, _ := json.Marshal(coreCfg)
	_, _ = stdin.Write(append(b, '\n'))

	select {
	case <-ready:
		return nil
	case err := <-failed:
		return err
	case <-time.After(20 * time.Second):
		return errors.New("Helper tidak merespons dalam 20 detik.")
	}
}

// ssh bisa hidup tapi jalurnya mampet total. Helper menguji SOCKS dengan salam
// sungguhan; kalau gagal beberapa kali, ssh dibunuh supaya dibangun ulang.
func (t *TunSocks) onStatus(ev map[string]any) {
	t.mu.Lock()
	t.status = ev
	down, _ := ev["socksDown"].(float64)
	ssh := t.ssh
	kill := int(down) >= stallTicks && time.Since(t.lastStallKill) > stallKillCooldown && ssh != nil && !t.reconnecting
	if kill {
		t.lastStallKill = time.Now()
	}
	t.mu.Unlock()
	if kill {
		t.log.Log("Jalur ke VPS mampet padahal proses SSH masih hidup. Memutus SSH supaya disambung ulang…")
		stopProc(ssh.Process)
	}
}

func (t *TunSocks) cleanup() {
	t.mu.Lock()
	stdin, done := t.coreStdin, t.coreDone
	t.mu.Unlock()
	if stdin != nil && done != nil {
		// Menutup stdin = helper membongkar routing sendiri lalu keluar. Prosesnya
		// milik root, jadi pipa ini satu-satunya kendali (dan memang cukup).
		_ = stdin.Close()
		select {
		case <-done:
		case <-time.After(8 * time.Second):
		}
	}
	// State masih ada = helper tidak sempat membongkar: bongkar paksa dari luar.
	if st := readState(); st != nil {
		if err := privCleanup(st, t.log); err != nil && t.log != nil {
			t.log.Log("Gagal membersihkan pengaturan jaringan: %v", err)
		}
		clearState()
	}
	t.mu.Lock()
	if t.ssh != nil && t.ssh.Process != nil {
		stopProc(t.ssh.Process)
	}
	t.ssh, t.core, t.coreStdin, t.corePid, t.iface, t.status = nil, nil, nil, 0, "", nil
	t.mu.Unlock()
}

func (t *TunSocks) Stop(log *Logger) {
	t.mu.Lock()
	t.wanted = false
	if log != nil {
		t.log = log
	}
	t.mu.Unlock()
	t.cleanup()
	if log != nil {
		log.Log("Full-tunnel TCP dimatikan.")
	}
}

// Status untuk Beranda. Helper memakai ulang kolom rx/tx: rx = koneksi dibuka, tx = gagal.
func (t *TunSocks) Status() map[string]any {
	t.mu.Lock()
	defer t.mu.Unlock()
	num := func(k string) float64 {
		if t.status == nil {
			return 0
		}
		v, _ := t.status[k].(float64)
		return v
	}
	online := false
	if t.status != nil {
		online, _ = t.status["online"].(bool)
	}
	return map[string]any{
		"running":     t.core != nil,
		"wanted":      t.wanted,
		"iface":       t.iface,
		"online":      online,
		"socksDown":   num("socksDown"),
		"activeConns": num("activeConns"),
		"openedConns": num("rx"),
		"failedConns": num("tx"),
	}
}
