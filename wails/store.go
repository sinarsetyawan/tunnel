package main

// Konfigurasi di ~/.tunnelku/config.json - berkas yang sama dengan versi Electron,
// jadi pengaturan, akun, dan sertifikat tetap terbawa saat pindah versi.
// Kolom yang tidak dikenal versi ini (peninggalan Electron) dipertahankan apa adanya.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// User Linux di VPS yang dipakai semua pengguna VPN (lihat access.go).
const AccessUser = "tunnelku"

// TUNNELKU_DIR hanya untuk tes, supaya tidak menyentuh pengaturan & kunci asli.
func configDir() string {
	if d := os.Getenv("TUNNELKU_DIR"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".tunnelku")
}

type VPS struct {
	Host    string `json:"host"`
	SSHUser string `json:"sshUser"`
	SSHPort int    `json:"sshPort"`
	SSHKey  string `json:"sshKey"`
}

type Account struct {
	Email string `json:"email"`
}

type BrowsingVPN struct {
	BypassDomains []string `json:"bypassDomains"`
	BypassCidrs   []string `json:"bypassCidrs"`
}

type Config struct {
	VPS         VPS         `json:"vps"`
	Account     Account     `json:"account"`
	BrowsingVPN BrowsingVPN `json:"browsingVpn"`

	raw map[string]json.RawMessage // seluruh isi berkas, termasuk kolom lama
}

func defaultConfig() *Config {
	return &Config{
		VPS:         VPS{SSHUser: "root", SSHPort: 22, SSHKey: "~/.ssh/id_ed25519"},
		BrowsingVPN: BrowsingVPN{BypassDomains: []string{}, BypassCidrs: []string{}},
		raw:         map[string]json.RawMessage{},
	}
}

func configFile() string { return filepath.Join(configDir(), "config.json") }

func loadConfig() *Config {
	c := defaultConfig()
	b, err := os.ReadFile(configFile())
	if err != nil {
		return c
	}
	if json.Unmarshal(b, &c.raw) != nil {
		c.raw = map[string]json.RawMessage{}
		return c
	}
	// Per bagian, supaya bagian yang rusak tidak menggagalkan yang lain.
	if v, ok := c.raw["vps"]; ok {
		_ = json.Unmarshal(v, &c.VPS)
	}
	if v, ok := c.raw["account"]; ok {
		_ = json.Unmarshal(v, &c.Account)
	}
	if v, ok := c.raw["browsingVpn"]; ok {
		_ = json.Unmarshal(v, &c.BrowsingVPN)
	}
	if c.BrowsingVPN.BypassDomains == nil {
		c.BrowsingVPN.BypassDomains = []string{}
	}
	if c.BrowsingVPN.BypassCidrs == nil {
		c.BrowsingVPN.BypassCidrs = []string{}
	}
	return c
}

func (c *Config) save() error {
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		return err
	}
	out := map[string]json.RawMessage{}
	for k, v := range c.raw {
		out[k] = v
	}
	// Kolom "vps" versi Electron punya isi tambahan (wgPort dll.): digabung, bukan ditimpa.
	out["vps"] = mergeJSON(c.raw["vps"], c.VPS)
	out["account"] = mustJSON(c.Account)
	out["browsingVpn"] = mergeJSON(c.raw["browsingVpn"], c.BrowsingVPN)
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	c.raw = out
	return os.WriteFile(configFile(), b, 0o600)
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func mergeJSON(old json.RawMessage, v any) json.RawMessage {
	m := map[string]json.RawMessage{}
	_ = json.Unmarshal(old, &m)
	n := map[string]json.RawMessage{}
	_ = json.Unmarshal(mustJSON(v), &n)
	for k, x := range n {
		m[k] = x
	}
	return mustJSON(m)
}

// Yang dikirim ke tampilan (app.js memakai config.vps.* dan config.browsingVpn.*).
func (c *Config) public() map[string]any {
	return map[string]any{"vps": c.VPS, "account": c.Account, "browsingVpn": c.BrowsingVPN}
}

// ---------- validasi (juga mencegah injeksi ke skrip VPS) ----------
// RE2 tidak punya lookahead, jadi batas panjang dicek terpisah.
var (
	reIPv4   = regexp.MustCompile(`^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$`)
	reLabel  = `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`
	reHostNm = regexp.MustCompile(`(?i)^(?:` + reLabel + `\.)*` + reLabel + `$`)
	reDomain = regexp.MustCompile(`(?i)^(?:` + reLabel + `\.)+[a-z]{2,63}$`)
	reUser   = regexp.MustCompile(`(?i)^[a-z_][a-z0-9_.-]{0,31}$`)
	reEmail  = regexp.MustCompile("(?i)^[^\\s@'\"`$\\\\]+@[^\\s@'\"`$\\\\]+\\.[a-z]{2,}$")
	rePath   = regexp.MustCompile("^[^'\"`$\\\\\\n]+$")
	reCIDR   = regexp.MustCompile(`^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}/(3[0-2]|[12]?\d)$`)
)

func validHost(h string) bool {
	if reIPv4.MatchString(h) {
		return true
	}
	return len(h) >= 1 && len(h) <= 253 && reHostNm.MatchString(h)
}
func validDomain(d string) bool { return len(d) <= 253 && reDomain.MatchString(d) }
func validEmail(e string) bool  { return reEmail.MatchString(e) }
func validPort(p int) bool      { return p >= 1 && p <= 65535 }

func (c *Config) validate() error {
	var e []string
	if c.VPS.Host != "" && !validHost(c.VPS.Host) {
		e = append(e, "Alamat VPS (IP/domain) belum valid.")
	}
	if !reUser.MatchString(c.VPS.SSHUser) {
		e = append(e, "User SSH tidak valid.")
	}
	if !validPort(c.VPS.SSHPort) {
		e = append(e, "Port SSH harus 1–65535.")
	}
	if c.VPS.SSHKey != "" && !rePath.MatchString(c.VPS.SSHKey) {
		e = append(e, "Path SSH key mengandung karakter tidak diizinkan.")
	}
	if c.Account.Email != "" && !validEmail(c.Account.Email) {
		e = append(e, "Email akun tidak valid.")
	}
	for _, cidr := range c.BrowsingVPN.BypassCidrs {
		if !reCIDR.MatchString(cidr) {
			e = append(e, fmt.Sprintf("Alamat pengecualian %q tidak valid (contoh: 36.66.184.29/32).", cidr))
		}
	}
	if len(e) > 0 {
		return errors.New(strings.Join(e, "\n"))
	}
	return nil
}

// applyPatch: menerapkan perubahan dari tampilan (config:save). Tampilan mengirim
// sebagian saja, mis. {vps:{host,...}} atau {browsingVpn:{bypassDomains:[...]}};
// angka bisa datang sebagai teks dari form.
func (c *Config) applyPatch(patch map[string]any) {
	if v, ok := patch["vps"].(map[string]any); ok {
		if s, ok := v["host"]; ok {
			c.VPS.Host = strings.TrimSpace(fmt.Sprint(s))
		}
		if s, ok := v["sshUser"]; ok {
			c.VPS.SSHUser = strings.TrimSpace(fmt.Sprint(s))
		}
		if s, ok := v["sshPort"]; ok {
			n, _ := strconv.Atoi(strings.TrimSpace(fmt.Sprint(s)))
			c.VPS.SSHPort = n
		}
		if s, ok := v["sshKey"]; ok {
			c.VPS.SSHKey = strings.TrimSpace(fmt.Sprint(s))
		}
	}
	if v, ok := patch["browsingVpn"].(map[string]any); ok {
		if list, ok := v["bypassDomains"].([]any); ok {
			// "*.contoh.com" dan "contoh.com" sama: keduanya mencakup seluruh subdomain.
			seen := map[string]bool{}
			out := []string{}
			for _, x := range list {
				d := strings.ToLower(strings.TrimSpace(fmt.Sprint(x)))
				d = strings.TrimPrefix(d, "*.")
				d = strings.Trim(d, ".")
				if d != "" && validDomain(d) && !seen[d] {
					seen[d] = true
					out = append(out, d)
				}
			}
			c.BrowsingVPN.BypassDomains = out
		}
		if list, ok := v["bypassCidrs"].([]any); ok {
			// IP telanjang = satu alamat persis: dilengkapi /32.
			seen := map[string]bool{}
			out := []string{}
			for _, x := range list {
				s := strings.TrimSpace(fmt.Sprint(x))
				if reIPv4.MatchString(s) {
					s += "/32"
				}
				if s != "" && !seen[s] {
					seen[s] = true
					out = append(out, s)
				}
			}
			c.BrowsingVPN.BypassCidrs = out
		}
	}
}
