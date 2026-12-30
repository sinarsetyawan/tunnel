package main

// Akses VPN per email dengan sertifikat SSH, tanpa backend.
//
// Alur:
//  1. Pengguna masuk dengan email. Aplikasi membuat kunci khusus di laptopnya
//     (~/.tunnelku/access/<email>/id_tunnelku) dan menampilkan KODE PERMINTAAN
//     (email + public key) untuk dikirim ke admin.
//  2. Admin menempel kode itu di halaman Pengguna. Laptop admin memegang kunci CA
//     (~/.tunnelku/ca/tunnelku_ca) dan menandatangani sertifikat: Key ID = email,
//     principal = user Linux "tunnelku", masa berlaku N hari, serial unik.
//     Hasilnya KODE AKSES (sertifikat + alamat VPS) untuk dikirim balik.
//  3. Pengguna menempel kode akses; VPN tersambung sebagai user "tunnelku".
//
// VPS cukup mempercayai CA (TrustedUserCAKeys) dan membaca daftar cabut (KRL).
// Daftar pengguna disimpan di VPS (/etc/tunnelku/users.json). Peran admin di
// aplikasi hanya tampilan; kekuatan admin yang sebenarnya adalah memegang kunci CA
// dan akses root ke VPS.

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	reqPrefix     = "TKMINTA1:"
	certPrefix    = "TKAKSES1:"
	remoteDir     = "/etc/tunnelku"
	renewWarnDays = 7
	isoMillis     = "2006-01-02T15:04:05.000Z"
)

var validDays = []int{30, 90, 180, 365}

var (
	reCert      = regexp.MustCompile(`^ssh-ed25519-cert-v01@openssh\.com [A-Za-z0-9+/]+={0,2}$`)
	reAcctChars = regexp.MustCompile(`[^a-z0-9._@+-]`)
	reSHA       = regexp.MustCompile(`SHA256:[A-Za-z0-9+/]+`)
)

func isoTime(t time.Time) string { return t.UTC().Format(isoMillis) }
func nowISO() string             { return isoTime(time.Now()) }

func accessDir() string { return filepath.Join(configDir(), "access") }
func legacyKey() string { return filepath.Join(accessDir(), "id_tunnelku") }
func accountDir(email string) string {
	return filepath.Join(accessDir(), reAcctChars.ReplaceAllString(normEmail(email), "_"))
}
func keyPath(email string) string      { return filepath.Join(accountDir(email), "id_tunnelku") }
func certPath(email string) string     { return keyPath(email) + "-cert.pub" }
func infoPath(email string) string     { return filepath.Join(accountDir(email), "akses.json") }
func passwordPath(email string) string { return filepath.Join(accountDir(email), "password.json") }
func caDir() string                    { return filepath.Join(configDir(), "ca") }
func caKey() string                    { return filepath.Join(caDir(), "tunnelku_ca") }

func normEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }
func exists(p string) bool      { _, err := os.Stat(p); return err == nil }

// ---------- daftar admin (assets/admins.json, disalin dari config/admins.json saat build) ----------

//go:embed assets/admins.json
var adminsJSON []byte

type adminEntry struct{ Email, PasswordHash string }

func adminEntries() []adminEntry {
	var f struct {
		Admins []json.RawMessage `json:"admins"`
	}
	if json.Unmarshal(adminsJSON, &f) != nil {
		return nil
	}
	var out []adminEntry
	for _, raw := range f.Admins {
		var s string
		var o struct {
			Email        string `json:"email"`
			PasswordHash string `json:"passwordHash"`
		}
		if json.Unmarshal(raw, &s) == nil {
			o.Email = s
		} else if json.Unmarshal(raw, &o) != nil {
			continue
		}
		if e := normEmail(o.Email); e != "" {
			out = append(out, adminEntry{e, o.PasswordHash})
		}
	}
	return out
}

func isAdmin(email string) bool {
	e := normEmail(email)
	if e == "" {
		return false
	}
	for _, a := range adminEntries() {
		if a.Email == e {
			return true
		}
	}
	return false
}

func adminPasswordHash(email string) string {
	for _, a := range adminEntries() {
		if a.Email == normEmail(email) {
			return a.PasswordHash
		}
	}
	return ""
}

func userPasswordHash(email string) string {
	b, err := os.ReadFile(passwordPath(email))
	if err != nil {
		return ""
	}
	var f struct {
		Hash string `json:"hash"`
	}
	_ = json.Unmarshal(b, &f)
	return f.Hash
}

func setUserPasswordHash(email, hash string) error {
	if err := os.MkdirAll(accountDir(email), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(map[string]string{"hash": hash})
	return os.WriteFile(passwordPath(email), b, 0o600)
}

// ---------- util ----------

func keygen(args ...string) (string, error) {
	cmd := newCmd("ssh-keygen", args...)
	out, err := cmd.Output()
	if err != nil {
		msg := err.Error()
		var ee *exec.ExitError
		if errors.As(err, &ee) && len(ee.Stderr) > 0 {
			msg = string(ee.Stderr)
		}
		return "", fmt.Errorf("ssh-keygen gagal: %s", strings.TrimSpace(msg))
	}
	return string(out), nil
}

func withTmp[T any](fn func(dir string) (T, error)) (T, error) {
	dir, err := os.MkdirTemp("", "tunnelku-akses-")
	if err != nil {
		var zero T
		return zero, err
	}
	defer os.RemoveAll(dir)
	return fn(dir)
}

func b64url(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

func unb64url(code, prefix, what string, v any) error {
	s := strings.Join(strings.Fields(code), "")
	if !strings.HasPrefix(s, prefix) {
		return fmt.Errorf("Ini bukan %s MBG (harus diawali %s).", what, prefix)
	}
	raw := strings.TrimRight(s[len(prefix):], "=")
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err == nil {
		err = json.Unmarshal(b, v)
	}
	if err != nil {
		return fmt.Errorf("%s%s rusak. Salin ulang selengkapnya.", strings.ToUpper(what[:1]), what[1:])
	}
	return nil
}

// Ambil "tipe base64" saja: komentar di public key bisa berisi apa pun.
func keyBody(line string) string {
	f := strings.Fields(line)
	if len(f) > 2 {
		f = f[:2]
	}
	return strings.Join(f, " ")
}

func fingerprint(pub string) (string, error) {
	return withTmp(func(dir string) (string, error) {
		f := filepath.Join(dir, "k.pub")
		if err := os.WriteFile(f, []byte(pub+"\n"), 0o600); err != nil {
			return "", err
		}
		out, err := keygen("-l", "-f", f)
		if err != nil {
			return "", err
		}
		m := reSHA.FindString(out)
		if m == "" {
			return "", errors.New("Tidak bisa membaca fingerprint kunci.")
		}
		return m, nil
	})
}

type CertInfo struct {
	KeyID      string   `json:"keyId"`
	Serial     int      `json:"serial"`
	KeyFp      string   `json:"keyFp"`
	CaFp       string   `json:"caFp"`
	ValidFrom  *string  `json:"validFrom"`
	ValidTo    *string  `json:"validTo"`
	Principals []string `json:"principals"`
	DaysLeft   *int     `json:"daysLeft,omitempty"`
	Expired    bool     `json:"expired"`
	RenewSoon  bool     `json:"renewSoon"`
}

var (
	reKeyID  = regexp.MustCompile(`Key ID: "([^"]*)"`)
	reSerial = regexp.MustCompile(`Serial: (\d+)`)
	reKeyFp  = regexp.MustCompile(`Public key: \S+ (SHA256:[A-Za-z0-9+/]+)`)
	reCaFp   = regexp.MustCompile(`Signing CA: \S+ (SHA256:[A-Za-z0-9+/]+)`)
	reValid  = regexp.MustCompile(`Valid: from (\S+) to (\S+)`)
)

func pick(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

// ssh-keygen menulis waktu lokal tanpa zona.
func localISO(s string) *string {
	t, err := time.ParseInLocation("2006-01-02T15:04:05", s, time.Local)
	if err != nil {
		return nil
	}
	v := isoTime(t)
	return &v
}

func certInfo(cert string) (CertInfo, error) {
	return withTmp(func(dir string) (CertInfo, error) {
		f := filepath.Join(dir, "k-cert.pub")
		if err := os.WriteFile(f, []byte(cert+"\n"), 0o600); err != nil {
			return CertInfo{}, err
		}
		out, err := keygen("-L", "-f", f)
		if err != nil {
			return CertInfo{}, err
		}
		ci := CertInfo{KeyID: pick(reKeyID, out), KeyFp: pick(reKeyFp, out), CaFp: pick(reCaFp, out), Principals: []string{}}
		ci.Serial, _ = strconv.Atoi(pick(reSerial, out))
		if m := reValid.FindStringSubmatch(out); m != nil {
			ci.ValidFrom, ci.ValidTo = localISO(m[1]), localISO(m[2])
		}
		if parts := strings.SplitN(out, "Principals:", 2); len(parts) == 2 {
			p := strings.SplitN(parts[1], "Critical Options:", 2)[0]
			ci.Principals = append(ci.Principals, strings.Fields(p)...)
		}
		return ci, nil
	})
}

func daysLeft(iso *string) *int {
	if iso == nil || *iso == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, *iso)
	if err != nil {
		return nil
	}
	d := int(math.Floor(time.Until(t).Hours() / 24))
	return &d
}

// ---------- sisi pengguna ----------

// Kunci versi awal (satu per laptop) dipindah ke folder email pemiliknya.
func migrateLegacy(email string) {
	lk := legacyKey()
	if !exists(lk) || !exists(lk+".pub") {
		return
	}
	b, _ := os.ReadFile(lk + ".pub")
	f := strings.Fields(string(b))
	owner := ""
	if len(f) > 2 {
		owner = f[2]
	}
	if normEmail(owner) != normEmail(email) || exists(keyPath(email)) {
		return
	}
	_ = os.MkdirAll(accountDir(email), 0o700)
	for _, suf := range []string{"", ".pub", "-cert.pub"} {
		if exists(lk + suf) {
			_ = os.Rename(lk+suf, keyPath(email)+suf)
		}
	}
}

func ensureUserKey(email string) error {
	migrateLegacy(email)
	if exists(keyPath(email)) && exists(keyPath(email)+".pub") {
		return nil
	}
	if err := os.MkdirAll(accountDir(email), 0o700); err != nil {
		return err
	}
	if _, err := keygen("-q", "-t", "ed25519", "-N", "", "-C", normEmail(email), "-f", keyPath(email)); err != nil {
		return err
	}
	return os.Chmod(keyPath(email), 0o600)
}

func removeUserKey(email string) {
	if email != "" {
		_ = os.RemoveAll(accountDir(email))
	}
}

func userPub(email string) string {
	if email == "" {
		return ""
	}
	b, err := os.ReadFile(keyPath(email) + ".pub")
	if err != nil {
		return ""
	}
	return keyBody(string(b))
}

type accessInfo struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	User string `json:"user"`
	// Alamat sebelumnya, cadangan sampai Host yang diumumkan VPS terbukti bisa dipakai (hostsync.go).
	PrevHost string `json:"prevHost,omitempty"`
}

func readInfo(email string) *accessInfo {
	b, err := os.ReadFile(infoPath(email))
	if err != nil {
		return nil
	}
	var i accessInfo
	if json.Unmarshal(b, &i) != nil || !validHost(i.Host) || !reUser.MatchString(i.User) {
		return nil
	}
	return &i
}

func requestCode(email string) string {
	pub := userPub(email)
	if pub == "" {
		return ""
	}
	return reqPrefix + b64url(map[string]string{"email": normEmail(email), "pub": pub})
}

type Request struct{ Email, Pub, Fp string }

func parseRequest(code string) (Request, error) {
	var r struct {
		Email string `json:"email"`
		Pub   string `json:"pub"`
	}
	if err := unb64url(code, reqPrefix, "kode permintaan", &r); err != nil {
		return Request{}, err
	}
	email, pub := normEmail(r.Email), keyBody(r.Pub)
	if !validEmail(email) {
		return Request{}, errors.New("Email di kode permintaan tidak valid.")
	}
	if !rePub.MatchString(pub) {
		return Request{}, errors.New("Public key di kode permintaan tidak valid (harus ssh-ed25519).")
	}
	fp, err := fingerprint(pub)
	if err != nil {
		return Request{}, err
	}
	return Request{email, pub, fp}, nil
}

// Pasang kode akses dari admin. Sertifikatnya harus untuk email & kunci laptop ini.
func installAccess(code, accountEmail string) (map[string]any, error) {
	var b struct {
		Email string `json:"email"`
		Cert  string `json:"cert"`
		Host  string `json:"host"`
		Port  any    `json:"port"`
		User  string `json:"user"`
	}
	if err := unb64url(code, certPrefix, "kode akses", &b); err != nil {
		return nil, err
	}
	cert := keyBody(b.Cert)
	if !reCert.MatchString(cert) {
		return nil, errors.New("Sertifikat di kode akses tidak valid.")
	}
	if normEmail(b.Email) != normEmail(accountEmail) {
		return nil, fmt.Errorf("Kode akses ini untuk %s, bukan untuk %s.", b.Email, accountEmail)
	}
	port, isNum := b.Port.(float64)
	if !validHost(b.Host) || !isNum || port != math.Trunc(port) || !reUser.MatchString(b.User) {
		return nil, errors.New("Alamat VPS di kode akses tidak valid.")
	}
	pub := userPub(accountEmail)
	if pub == "" {
		return nil, errors.New("Kunci laptop ini belum ada. Masuk dulu dengan email.")
	}
	info, err := certInfo(cert)
	if err != nil {
		return nil, err
	}
	myFp, err := fingerprint(pub)
	if err != nil {
		return nil, err
	}
	if info.KeyFp != myFp {
		return nil, errors.New("Kode akses ini dibuat untuk kunci lain. Kirim ulang kode permintaan terbaru ke admin.")
	}
	if info.ValidTo != nil {
		if t, _ := time.Parse(time.RFC3339, *info.ValidTo); !t.After(time.Now()) {
			return nil, errors.New("Kode akses ini sudah kedaluwarsa. Minta perpanjangan ke admin.")
		}
	}
	if err := os.WriteFile(certPath(accountEmail), []byte(cert+" "+normEmail(b.Email)+"\n"), 0o644); err != nil {
		return nil, err
	}
	ib, _ := json.Marshal(accessInfo{Host: b.Host, Port: int(port), User: b.User})
	if err := os.WriteFile(infoPath(accountEmail), ib, 0o600); err != nil {
		return nil, err
	}
	return map[string]any{"host": b.Host, "port": int(port), "user": b.User, "info": info}, nil
}

type AccountStatus struct {
	Email       string    `json:"email"`
	Admin       bool      `json:"admin"`
	AdminLocked bool      `json:"adminLocked"`
	HasKey      bool      `json:"hasKey"`
	RequestCode string    `json:"requestCode"`
	Cert        *CertInfo `json:"cert"`
	CaFp        string    `json:"caFp"`
	Target      *Target   `json:"target"`
}

// adminUnlocked: email admin yang sudah memasukkan password di sesi aplikasi ini.
func accountStatus(cfg *Config, adminUnlocked string) AccountStatus {
	email := normEmail(cfg.Account.Email)
	if email != "" {
		migrateLegacy(email)
	}
	adm := isAdmin(email)
	out := AccountStatus{
		Email:       email,
		Admin:       adm && adminUnlocked == email,
		AdminLocked: adm && adminUnlocked != email,
		HasKey:      userPub(email) != "",
	}
	if email != "" {
		out.RequestCode = requestCode(email)
	}
	if email != "" && exists(certPath(email)) {
		if b, err := os.ReadFile(certPath(email)); err == nil {
			if ci, err := certInfo(keyBody(string(b))); err == nil {
				left := daysLeft(ci.ValidTo)
				ci.DaysLeft = left
				ci.Expired = left != nil && *left < 0
				ci.RenewSoon = left != nil && *left < renewWarnDays
				out.Cert = &ci
			}
		}
	}
	if out.Admin && exists(caKey()+".pub") {
		if b, err := os.ReadFile(caKey() + ".pub"); err == nil {
			out.CaFp, _ = fingerprint(keyBody(string(b)))
		}
	}
	if t, err := tunnelTarget(cfg, out); err == nil {
		out.Target = &t
	}
	return out
}

// Ke mana & sebagai siapa SSH VPN tersambung.
//   - Punya sertifikat yang masih berlaku: user "tunnelku" + kunci akses email ini.
//   - Admin tanpa sertifikat: cadangan lama, akses root di Pengaturan.
func tunnelTarget(cfg *Config, st AccountStatus) (Target, error) {
	email, cert := st.Email, st.Cert
	if cert != nil && !cert.Expired && exists(keyPath(email)) {
		i := readInfo(email)
		host, user, prev := cfg.VPS.Host, AccessUser, ""
		if i != nil {
			if i.Host != "" {
				host = i.Host
			}
			if i.User != "" {
				user = i.User
			}
			if validHost(i.PrevHost) && i.PrevHost != host {
				prev = i.PrevHost
			}
		}
		if host != "" {
			return Target{Host: host, User: user, Key: keyPath(email), Cert: certPath(email), Via: "sertifikat", Email: email, PrevHost: prev}, nil
		}
	}
	if st.Admin && cfg.VPS.Host != "" {
		u := cfg.VPS.SSHUser
		if u == "" {
			u = "root"
		}
		return Target{Host: cfg.VPS.Host, User: u, Key: cfg.VPS.SSHKey, Via: "root"}, nil
	}
	if cert != nil && cert.Expired {
		return Target{}, fmt.Errorf("Akses %s sudah kedaluwarsa. Minta perpanjangan ke admin, lalu tempel kode akses baru di halaman Akun.", email)
	}
	if email == "" {
		return Target{}, errors.New("Masuk dulu dengan email di halaman Akun.")
	}
	return Target{}, errors.New("Belum punya akses VPN. Kirim kode permintaan di halaman Akun ke admin, lalu tempel kode akses balasannya.")
}

// ---------- sisi admin: CA ----------

func ensureCa() (string, error) {
	if err := os.MkdirAll(caDir(), 0o700); err != nil {
		return "", err
	}
	if !exists(caKey()) {
		if _, err := keygen("-q", "-t", "ed25519", "-N", "", "-C", "tunnelku-ca", "-f", caKey()); err != nil {
			return "", err
		}
		_ = os.Chmod(caKey(), 0o600)
	}
	b, err := os.ReadFile(caKey() + ".pub")
	if err != nil {
		return "", err
	}
	return keyBody(string(b)), nil
}

func signCert(email, pub string, serial, days int) (string, error) {
	if !exists(caKey()) {
		return "", errors.New(`Kunci CA belum ada. Jalankan "Setup VPS otomatis" dulu.`)
	}
	return withTmp(func(dir string) (string, error) {
		f := filepath.Join(dir, "user.pub")
		if err := os.WriteFile(f, []byte(pub+" "+email+"\n"), 0o600); err != nil {
			return "", err
		}
		if _, err := keygen("-q", "-s", caKey(),
			"-I", email, // muncul di log sshd: "ID <email> (serial N)"
			"-n", AccessUser,
			"-V", fmt.Sprintf("-5m:+%dd", days), // toleransi jam laptop yang sedikit maju
			"-z", strconv.Itoa(serial),
			"-O", "clear", "-O", "permit-port-forwarding",
			f); err != nil {
			return "", err
		}
		b, err := os.ReadFile(filepath.Join(dir, "user-cert.pub"))
		if err != nil {
			return "", err
		}
		return keyBody(string(b)), nil
	})
}

func accessCode(email, cert, host string, port int) string {
	// Urutan kunci sama dengan versi JS.
	return certPrefix + b64url(struct {
		Email string `json:"email"`
		Cert  string `json:"cert"`
		Host  string `json:"host"`
		Port  int    `json:"port"`
		User  string `json:"user"`
	}{email, cert, host, port, AccessUser})
}

// ---------- sisi admin: daftar pengguna (/etc/tunnelku/users.json) ----------

type CertRec struct {
	Serial   int    `json:"serial"`
	ValidTo  string `json:"validTo"`
	IssuedAt string `json:"issuedAt,omitempty"`
}

type RegUser struct {
	Email      string    `json:"email"`
	Status     string    `json:"status"`
	AddedAt    string    `json:"addedAt,omitempty"`
	ApprovedAt string    `json:"approvedAt,omitempty"`
	Pub        string    `json:"pub,omitempty"`
	Fp         string    `json:"fp,omitempty"`
	Certs      []CertRec `json:"certs,omitempty"`
	RevokedAt  string    `json:"revokedAt,omitempty"`
}

type Registry struct {
	V              int                 `json:"v"`
	NextSerial     int                 `json:"nextSerial"`
	RevokedSerials []int               `json:"revokedSerials"`
	Users          map[string]*RegUser `json:"users"`
}

func parseRegistry(b []byte) (*Registry, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	r := &Registry{V: 1, NextSerial: 1, RevokedSerials: []int{}, Users: map[string]*RegUser{}}
	if v, ok := raw["v"]; ok {
		_ = json.Unmarshal(v, &r.V)
	}
	var ns float64
	if v, ok := raw["nextSerial"]; ok && json.Unmarshal(v, &ns) == nil && ns >= 1 {
		r.NextSerial = int(ns)
	}
	var rs []any
	if v, ok := raw["revokedSerials"]; ok && json.Unmarshal(v, &rs) == nil {
		for _, x := range rs {
			switch n := x.(type) {
			case float64:
				if n == math.Trunc(n) {
					r.RevokedSerials = append(r.RevokedSerials, int(n))
				}
			case string:
				if i, err := strconv.Atoi(n); err == nil {
					r.RevokedSerials = append(r.RevokedSerials, i)
				}
			}
		}
	}
	if v, ok := raw["users"]; ok {
		var users map[string]*RegUser
		if json.Unmarshal(v, &users) == nil && users != nil {
			for k, u := range users {
				if u != nil {
					r.Users[k] = u
				}
			}
		}
	}
	return r, nil
}

type UserView struct {
	Email      string  `json:"email"`
	State      string  `json:"state"` // invited | active | expired | revoked
	AddedAt    *string `json:"addedAt"`
	ApprovedAt *string `json:"approvedAt"`
	ValidTo    *string `json:"validTo"`
	DaysLeft   *int    `json:"daysLeft"`
	Serial     *int    `json:"serial"`
	Fp         string  `json:"fp"`
	CanRenew   bool    `json:"canRenew"`
	LastSeen   *string `json:"lastSeen"`
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func userView(u *RegUser, lastSeen map[string]string) UserView {
	v := UserView{Email: u.Email, State: u.Status, AddedAt: strPtr(u.AddedAt), ApprovedAt: strPtr(u.ApprovedAt),
		Fp: u.Fp, CanRenew: u.Pub != "" && u.Status != "revoked", LastSeen: strPtr(lastSeen[u.Email])}
	if n := len(u.Certs); n > 0 {
		latest := u.Certs[n-1]
		v.ValidTo = strPtr(latest.ValidTo)
		v.DaysLeft = daysLeft(v.ValidTo)
		s := latest.Serial
		v.Serial = &s
	}
	if v.State == "active" && v.DaysLeft != nil && *v.DaysLeft < 0 {
		v.State = "expired"
	}
	return v
}

func addEmails(reg *Registry, emails []string) ([]string, error) {
	added := []string{}
	for _, raw := range emails {
		email := normEmail(raw)
		if email == "" {
			continue
		}
		if !validEmail(email) {
			return nil, fmt.Errorf(`Email "%s" tidak valid.`, raw)
		}
		u := reg.Users[email]
		if u != nil && u.Status != "revoked" {
			continue
		}
		if u == nil {
			u = &RegUser{}
		}
		u.Email, u.Status, u.AddedAt = email, "invited", nowISO()
		reg.Users[email] = u
		added = append(added, email)
	}
	return added, nil
}

func approve(reg *Registry, req Request, days int, vpsHost string) (string, error) {
	if !slices.Contains(validDays, days) {
		return "", errors.New("Masa berlaku tidak valid.")
	}
	u := reg.Users[req.Email]
	if u == nil {
		return "", fmt.Errorf("%s belum terdaftar. Tambahkan dulu emailnya di daftar pengguna.", req.Email)
	}
	// Kunci baru untuk email yang sama (laptop baru / masuk ulang): sertifikat lama dicabut.
	if u.Pub != "" && u.Pub != req.Pub {
		revokeSerials(reg, u)
	}
	serial := reg.NextSerial
	reg.NextSerial++
	cert, err := signCert(req.Email, req.Pub, serial, days)
	if err != nil {
		return "", err
	}
	now := time.Now()
	u.Email, u.Pub, u.Fp, u.Status, u.ApprovedAt = req.Email, req.Pub, req.Fp, "active", isoTime(now)
	u.Certs = append(u.Certs, CertRec{serial, isoTime(now.Add(time.Duration(days) * 24 * time.Hour)), isoTime(now)})
	if len(u.Certs) > 20 {
		u.Certs = u.Certs[len(u.Certs)-20:]
	}
	return accessCode(req.Email, cert, vpsHost, bypassPort), nil
}

func revokeSerials(reg *Registry, u *RegUser) {
	for _, c := range u.Certs {
		if !slices.Contains(reg.RevokedSerials, c.Serial) {
			reg.RevokedSerials = append(reg.RevokedSerials, c.Serial)
		}
	}
}

func revoke(reg *Registry, email string) error {
	u := reg.Users[email]
	if u == nil {
		return fmt.Errorf("%s tidak ada di daftar.", email)
	}
	revokeSerials(reg, u)
	u.Status, u.RevokedAt = "revoked", nowISO()
	return nil
}

func removeUser(reg *Registry, email string) {
	if u := reg.Users[email]; u != nil {
		revokeSerials(reg, u) // serialnya tetap di KRL walau emailnya dihapus
		delete(reg.Users, email)
	}
}

func krlSpec(reg *Registry) string {
	var b strings.Builder
	for _, s := range reg.RevokedSerials {
		fmt.Fprintf(&b, "serial: %d\n", s)
	}
	return b.String()
}

var reLastSeen = regexp.MustCompile(`^(\d+)(?:\.\d+)? .*Accepted publickey for \S+ .* ID (\S+) \(serial \d+\)`)

func parseLastSeen(text string) map[string]string {
	seen := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		m := reLastSeen.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		sec, _ := strconv.ParseInt(m[1], 10, 64)
		t := isoTime(time.Unix(sec, 0))
		email := normEmail(m[2])
		if seen[email] < t {
			seen[email] = t
		}
	}
	return seen
}
