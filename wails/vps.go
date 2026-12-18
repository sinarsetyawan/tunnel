package main

// Setup VPS & perintah jarak jauh lewat SSH admin.
// Skrip setup ada di assets/provision.sh.tmpl; satu-satunya nilai yang diisi saat
// dijalankan adalah public key CA ({{CA_PUB}}).

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"sync"
)

//go:embed assets/provision.sh.tmpl
var provisionTmpl string

var rePub = regexp.MustCompile(`^ssh-ed25519 [A-Za-z0-9+/]+={0,2}$`)

// host: nama VPS dari Pengaturan. Kalau berupa domain, skrip juga menyiapkan jalur
// lewat Cloudflare (wsssh.go) untuk nama itu; IP = tanpa jalur Cloudflare.
func buildProvisionScript(caPub, host string) (string, error) {
	if caPub != "" && !rePub.MatchString(caPub) {
		return "", errors.New("Public key CA tidak valid.")
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if reIPv4.MatchString(host) {
		host = ""
	}
	if host != "" && !validDomain(host) {
		return "", fmt.Errorf("Alamat VPS %q bukan domain atau IPv4 yang valid.", host)
	}
	s := strings.Replace(provisionTmpl, "{{CA_PUB}}", caPub, 1)
	return strings.Replace(s, "{{TUNNEL_HOST}}", host, 1), nil
}

type sshResult struct {
	code     int
	out, err string
}

type lineWriter struct {
	mu     sync.Mutex
	buf    *bytes.Buffer
	onLine func(string)
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	if w.onLine != nil {
		for _, l := range strings.Split(string(p), "\n") {
			if strings.TrimSpace(l) != "" {
				w.onLine(l)
			}
		}
	}
	return len(p), nil
}

func sshRun(cfg *Config, port int, script string, onLine func(string)) (sshResult, error) {
	if cfg.VPS.Host == "" {
		return sshResult{}, errors.New("Isi dulu alamat VPS di Pengaturan.")
	}
	remote := "sudo -n bash -s"
	if cfg.VPS.SSHUser == "root" {
		remote = "bash -s"
	}
	// Nama VPS di-proxy Cloudflare: SSH mentah tidak diteruskan, lewat WebSocket (wsssh.go).
	var extra []string
	if lp, stop, ok, err := openCloudflareRelay(cfg.VPS.Host, resolveIPv4(cfg.VPS.Host)); err != nil {
		return sshResult{}, err
	} else if ok {
		defer stop()
		port, extra = lp, sshRelayArgs(cfg.VPS.Host)
	}
	args := []string{
		"-p", fmt.Sprint(port),
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=15",
		"-o", "ServerAliveInterval=15",
	}
	args = append(args, extra...)
	if cfg.VPS.SSHKey != "" {
		args = append(args, "-i", expandHome(cfg.VPS.SSHKey), "-o", "IdentitiesOnly=yes")
	}
	args = append(args, cfg.VPS.SSHUser+"@"+cfg.VPS.Host, remote)
	cmd := newCmd("ssh", args...)
	var out, errb bytes.Buffer
	cmd.Stdin = strings.NewReader(script)
	cmd.Stdout = &lineWriter{buf: &out, onLine: onLine}
	cmd.Stderr = &lineWriter{buf: &errb, onLine: onLine}
	err := cmd.Run()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		return sshResult{}, fmt.Errorf("Tidak bisa menjalankan ssh: %v", err)
	}
	return sshResult{code: exitCode(err), out: out.String(), err: errb.String()}, nil
}

// Port SSH biasa (mis. 22) sering diblokir jaringan kantor; coba lagi lewat 443 (sslh).
func sshRunAnyPort(cfg *Config, script string, onLine func(string), log *Logger) (sshResult, error) {
	primary := cfg.VPS.SSHPort
	r, err := sshRun(cfg, primary, script, onLine)
	if err != nil {
		return r, err
	}
	if r.code == 255 && primary != bypassPort && !behindCloudflare(resolveIPv4(cfg.VPS.Host)) {
		if log != nil {
			log.Log("Port %d gagal, coba lewat port %d (sslh)…", primary, bypassPort)
		}
		if r, err = sshRun(cfg, bypassPort, script, onLine); err != nil {
			return r, err
		}
	}
	if r.code == 255 {
		return r, fmt.Errorf("Koneksi SSH admin ke %s gagal. Cek alamat, user, port, dan SSH key di Pengaturan.", cfg.VPS.Host)
	}
	return r, nil
}

func provision(cfg *Config, log *Logger, caPub string) error {
	script, err := buildProvisionScript(caPub, cfg.VPS.Host)
	if err != nil {
		return err
	}
	log.Log("SSH ke %s@%s:%d…", cfg.VPS.SSHUser, cfg.VPS.Host, cfg.VPS.SSHPort)
	ok := false
	r, err := sshRunAnyPort(cfg, script, func(l string) {
		if strings.TrimSpace(l) == "TUNNELKU_VPN_OK" {
			ok = true
		} else {
			log.Log("%s", l)
		}
	}, log)
	if err != nil {
		return err
	}
	if r.code != 0 || !ok {
		return fmt.Errorf("Setup VPS gagal (exit %d). Lihat tab Log.", r.code)
	}
	return nil
}

// Untuk perintah pendek: keluaran dikembalikan, bukan di-log.
func runRemote(cfg *Config, script string) (string, error) {
	r, err := sshRunAnyPort(cfg, script, nil, nil)
	if err != nil {
		return "", err
	}
	if r.code != 0 {
		s := strings.TrimSpace(r.err)
		if s == "" {
			s = strings.TrimSpace(r.out)
		}
		lines := strings.Split(s, "\n")
		if len(lines) > 3 {
			lines = lines[len(lines)-3:]
		}
		if msg := strings.Join(lines, " "); msg != "" {
			return "", errors.New(msg)
		}
		return "", fmt.Errorf("Perintah di VPS gagal (exit %d).", r.code)
	}
	return r.out, nil
}
