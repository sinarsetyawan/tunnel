package main

// Metode yang dipanggil tampilan.
// Error dikembalikan sebagai teks; frontend/api-wails.js membungkusnya jadi Error.

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	goruntime "runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

const (
	maxTries = 5
	lockFor  = 30 * time.Second
)

type failure struct {
	count int
	until time.Time
}

type App struct {
	ctx context.Context
	log *Logger
	vpn *TunSocks

	mu            sync.Mutex // menjaga cfg, adminUnlocked, failures
	cfg           *Config
	adminUnlocked string // email admin yang sudah memasukkan password di sesi ini
	failures      map[string]*failure

	busy, vpnBusy sync.Mutex
}

func NewApp() *App {
	return &App{log: &Logger{}, vpn: &TunSocks{}, cfg: loadConfig(), failures: map[string]*failure{}}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	a.log.mu.Lock()
	a.log.emit = func(line string) { runtime.EventsEmit(ctx, "log", line) }
	a.log.mu.Unlock()
	go killStray()
	go recoverStaleState(a.log)
}

// Menutup aplikasi = matikan VPN supaya routing tidak tertinggal.
func (a *App) shutdown(ctx context.Context) {
	if a.vpn.Running() || a.vpn.Wanted() {
		a.vpn.Stop(a.log)
	}
}

func (a *App) guard(fn func() (any, error)) (any, error) {
	if !a.busy.TryLock() {
		return nil, errors.New("Masih ada proses berjalan, tunggu sebentar.")
	}
	defer a.busy.Unlock()
	return fn()
}

func (a *App) guardVpn(fn func() (any, error)) (any, error) {
	if !a.vpnBusy.TryLock() {
		return nil, errors.New("Browsing lewat VPS sedang diproses, tunggu sebentar.")
	}
	defer a.vpnBusy.Unlock()
	return fn()
}

func (a *App) acct() AccountStatus {
	a.mu.Lock()
	cfg, unlocked := a.cfg, a.adminUnlocked
	a.mu.Unlock()
	return accountStatus(cfg, unlocked)
}

func (a *App) requireAdmin() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := normEmail(a.cfg.Account.Email)
	if !isAdmin(e) {
		return errors.New("Hanya admin yang bisa melakukan ini.")
	}
	if a.adminUnlocked != e {
		return errors.New("Masukkan password admin dulu di halaman Akun.")
	}
	return nil
}

// Salah password berkali-kali = jeda, supaya tidak bisa ditebak dengan mencoba terus.
func (a *App) failed(email string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.failures[email]
	if f == nil {
		f = &failure{}
		a.failures[email] = f
	}
	f.count++
	if f.count >= maxTries {
		f.until, f.count = time.Now().Add(lockFor), 0
	}
	left := ""
	if !f.until.After(time.Now()) {
		left = fmt.Sprintf(" (sisa %d percobaan sebelum jeda)", maxTries-f.count)
	}
	return errors.New("Password salah." + left)
}

func (a *App) checkPassword(email, pw, confirm string) error {
	a.mu.Lock()
	f := a.failures[email]
	if f != nil && f.until.After(time.Now()) {
		secs := int(math.Ceil(time.Until(f.until).Seconds()))
		a.mu.Unlock()
		return fmt.Errorf("Terlalu banyak salah password. Coba lagi dalam %d detik.", secs)
	}
	a.mu.Unlock()
	if isAdmin(email) {
		h := adminPasswordHash(email)
		if h == "" {
			return fmt.Errorf("Password admin untuk %s belum diatur. Jalankan: cd wails && go run ./cmd/admin-password %s, lalu build ulang aplikasi.", email, email)
		}
		if !verifyPassword(pw, h) {
			return a.failed(email)
		}
	} else {
		h := userPasswordHash(email)
		if h == "" {
			if pw != confirm {
				return errors.New("Kedua password tidak sama. Ketik ulang.")
			}
			nh, err := hashPassword(pw)
			if err != nil {
				return err
			}
			if err := setUserPasswordHash(email, nh); err != nil {
				return err
			}
		} else if !verifyPassword(pw, h) {
			return a.failed(email)
		}
	}
	a.mu.Lock()
	delete(a.failures, email)
	a.mu.Unlock()
	return nil
}

func (a *App) saveCfg() {
	if err := a.cfg.save(); err != nil {
		a.log.Log("Gagal menyimpan pengaturan: %v", err)
	}
}

// ---------- umum ----------

func (a *App) GetState() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	return map[string]any{"config": a.cfg.public(), "logs": a.log.Lines(), "platform": goruntime.GOOS, "configDir": configDir()}
}

func (a *App) GetStatus() map[string]any {
	return map[string]any{"coreFound": len(helperBin) > 0}
}

func (a *App) SaveConfig(patch map[string]any) (any, error) {
	return a.guard(func() (any, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		next := *a.cfg // akun tidak bisa diubah dari sini (lewat Login / Logout)
		if err := next.applyPatch(patch); err != nil {
			return nil, err
		}
		if err := next.validate(); err != nil {
			return nil, err
		}
		*a.cfg = next
		a.saveCfg()
		a.log.Log("Pengaturan disimpan.")
		return a.cfg.public(), nil
	})
}

func (a *App) Provision() (any, error) {
	return a.guard(func() (any, error) {
		if err := a.requireAdmin(); err != nil {
			return nil, err
		}
		cfg := a.cfg
		errs := []string{}
		if err := cfg.validate(); err != nil {
			errs = append(errs, err.Error())
		}
		if cfg.VPS.Host == "" {
			errs = append(errs, "Isi dulu alamat VPS.")
		}
		if len(errs) > 0 {
			return nil, errors.New(strings.Join(errs, "\n"))
		}
		// Kunci CA dibuat sekali di laptop admin; VPS hanya menerima public key-nya.
		caPub, err := ensureCa()
		if err != nil {
			return nil, err
		}
		if err := provision(cfg, a.log, caPub); err != nil {
			return nil, err
		}
		a.log.Log("VPS siap untuk VPN. Setujui akses laptop ini di halaman Akun, lalu nyalakan dari Beranda.")
		return cfg.public(), nil
	})
}

func (a *App) OpenUrl(url string) {
	if strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://") {
		runtime.BrowserOpenURL(a.ctx, url)
	}
}

func (a *App) Copy(text string) { _ = runtime.ClipboardSetText(a.ctx, text) }

// ---------- izin sistem macOS ----------

func (a *App) GetPrivilegedStatus() PrivStatus { return privStatus() }

func (a *App) InstallPrivileged() (any, error) {
	return a.guardVpn(func() (any, error) { return privInstall(a.log) })
}

func (a *App) UninstallPrivileged() (any, error) {
	return a.guardVpn(func() (any, error) {
		if a.vpn.Running() {
			a.vpn.Stop(a.log)
		}
		return privUninstall(a.log)
	})
}

func (a *App) GetPrivilegedCommand() (string, error) { return privManualCommand() }

// ---------- VPN ----------

func (a *App) StartTunSocks() (any, error) {
	return a.guardVpn(func() (any, error) {
		err := func() error {
			t, err := tunnelTarget(a.cfg, a.acct())
			if err != nil {
				return err
			}
			if t.Via == "root" {
				a.log.Log("Belum ada sertifikat untuk laptop ini: memakai akses root admin dari Pengaturan.")
			}
			return a.vpn.Start(a.cfg, a.log, t)
		}()
		if err != nil {
			// Toast cuma tampil beberapa detik; catat juga di log.
			a.log.Log("Gagal menyalakan full-tunnel: %v", err)
			return nil, err
		}
		return map[string]any{"running": true}, nil
	})
}

func (a *App) StopTunSocks() (any, error) {
	return a.guardVpn(func() (any, error) {
		a.vpn.Stop(a.log)
		return map[string]any{"running": false}, nil
	})
}

func (a *App) GetTunSocksStatus() map[string]any {
	s := a.vpn.Status()
	busy := !a.vpnBusy.TryLock()
	if !busy {
		a.vpnBusy.Unlock()
	}
	s["busy"] = busy
	return s
}

// ---------- akun ----------

func (a *App) GetAccount() AccountStatus { return a.acct() }

func (a *App) CheckEmail(email string) map[string]bool {
	e := normEmail(email)
	return map[string]bool{"admin": isAdmin(e), "hasPassword": isAdmin(e) || userPasswordHash(e) != ""}
}

func (a *App) vpnActive() bool { return a.vpn.Running() || a.vpn.Wanted() }

func (a *App) Login(email, password, confirm string) (any, error) {
	return a.guard(func() (any, error) {
		e := normEmail(email)
		if !validEmail(e) {
			return nil, errors.New("Email tidak valid.")
		}
		if a.vpnActive() {
			return nil, errors.New("Matikan VPN dulu sebelum ganti akun.")
		}
		if err := a.checkPassword(e, password, confirm); err != nil {
			return nil, err
		}
		if err := ensureUserKey(e); err != nil { // kunci lama email ini dipakai lagi kalau sudah ada
			return nil, err
		}
		a.mu.Lock()
		a.cfg.Account.Email = e
		a.adminUnlocked = ""
		if isAdmin(e) {
			a.adminUnlocked = e
		}
		a.saveCfg()
		a.mu.Unlock()
		suffix := ""
		if isAdmin(e) {
			suffix = " (admin)"
		}
		a.log.Log("Masuk sebagai %s%s.", e, suffix)
		return a.acct(), nil
	})
}

// Admin yang masih masuk dari sesi sebelumnya: buka fitur admin dengan password.
func (a *App) UnlockAdmin(password string) (any, error) {
	return a.guard(func() (any, error) {
		e := normEmail(a.cfg.Account.Email)
		if !isAdmin(e) {
			return nil, errors.New("Akun ini bukan admin.")
		}
		if err := a.checkPassword(e, password, password); err != nil {
			return nil, err
		}
		a.mu.Lock()
		a.adminUnlocked = e
		a.mu.Unlock()
		a.log.Log("Fitur admin dibuka untuk %s.", e)
		return a.acct(), nil
	})
}

// Lupa password (pengguna biasa): hapus password BESERTA kunci & sertifikat email itu
// di laptop ini, jadi wajib disetujui admin lagi.
func (a *App) ForgotPassword(email string) (any, error) {
	return a.guard(func() (any, error) {
		e := normEmail(email)
		if !validEmail(e) {
			return nil, errors.New("Isi email dulu.")
		}
		if isAdmin(e) {
			return nil, fmt.Errorf("Password admin diatur ulang di Terminal: cd wails && go run ./cmd/admin-password %s, lalu build ulang aplikasi.", e)
		}
		if normEmail(a.cfg.Account.Email) == e {
			if a.vpnActive() {
				a.vpn.Stop(a.log)
			}
			a.mu.Lock()
			a.cfg.Account.Email = ""
			a.saveCfg()
			a.mu.Unlock()
		}
		removeUserKey(e)
		a.mu.Lock()
		delete(a.failures, e)
		a.mu.Unlock()
		a.log.Log("Lupa password: data %s di laptop ini dihapus. Masuk lagi dengan password baru, lalu minta persetujuan ulang ke admin.", e)
		return a.acct(), nil
	})
}

// forget=false: cuma ganti akun (kunci & kode akses tetap). forget=true: hapus semuanya.
func (a *App) Logout(forget bool) (any, error) {
	return a.guard(func() (any, error) {
		if a.vpnActive() {
			a.vpn.Stop(a.log)
		}
		e := a.cfg.Account.Email
		if forget {
			removeUserKey(e)
			a.log.Log("Akun %s dihapus dari laptop ini (kunci & kode akses).", e)
		} else {
			name := e
			if name == "" {
				name = "akun"
			}
			a.log.Log("Keluar dari %s.", name)
		}
		a.mu.Lock()
		a.cfg.Account.Email = ""
		a.adminUnlocked = ""
		a.saveCfg()
		a.mu.Unlock()
		return a.acct(), nil
	})
}

func idDate(iso *string) string {
	if iso == nil {
		return "-"
	}
	t, err := time.Parse(time.RFC3339, *iso)
	if err != nil {
		return *iso
	}
	return t.Local().Format("2/1/2006") // sama dengan toLocaleDateString('id-ID')
}

func (a *App) InstallAccess(code string) (any, error) {
	return a.guard(func() (any, error) {
		email := a.cfg.Account.Email
		r, err := installAccess(code, email)
		if err != nil {
			return nil, err
		}
		info := r["info"].(CertInfo)
		a.log.Log("Kode akses terpasang untuk %s: berlaku sampai %s (serial %d).", email, idDate(info.ValidTo), info.Serial)
		return a.acct(), nil
	})
}

// ---------- pengguna (khusus admin; peran dicek di sini, bukan cuma di tampilan) ----------

func (a *App) adminOp(fn func() (any, error)) (any, error) {
	return a.guard(func() (any, error) {
		if err := a.requireAdmin(); err != nil {
			return nil, err
		}
		return fn()
	})
}

func (a *App) listUsers() (map[string]any, error) {
	ru, err := loadUsers(a.cfg)
	if err != nil {
		return nil, err
	}
	return a.usersView(ru)
}

// usersView menyusun tampilan daftar dari data yang sudah dibaca, supaya sesudah
// mengubah daftar tidak perlu SSH ke VPS sekali lagi.
func (a *App) usersView(ru *remoteUsers) (map[string]any, error) {
	localCa, err := ensureCa()
	if err != nil {
		return nil, err
	}
	list := []UserView{}
	for _, u := range ru.reg.Users {
		list = append(list, userView(u, ru.lastSeen))
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Email < list[j].Email })
	return map[string]any{"users": list, "caMismatch": ru.remoteCa != localCa, "validDays": validDays}, nil
}

// signs=true: operasi yang menandatangani sertifikat; CA lokal harus sama dengan yang
// dipercaya VPS, kalau tidak sertifikatnya pasti ditolak.
func (a *App) mutate(signs, kick bool, fn func(*Registry) (string, error)) (string, *remoteUsers, error) {
	ru, err := loadUsers(a.cfg)
	if err != nil {
		return "", nil, err
	}
	if signs {
		localCa, err := ensureCa()
		if err != nil {
			return "", nil, err
		}
		if ru.remoteCa != localCa {
			return "", nil, errors.New("Kunci CA di laptop ini berbeda dengan yang dipercaya VPS. Salin folder ~/.tunnelku/ca dari laptop admin utama, atau jalankan Setup VPS lagi (semua pengguna lalu perlu kode akses baru).")
		}
	}
	res, err := fn(ru.reg)
	if err != nil {
		return "", nil, err
	}
	if err := saveUsers(a.cfg, ru.reg, kick); err != nil {
		return "", nil, err
	}
	return res, ru, nil
}

func (a *App) ListUsers() (any, error) {
	return a.adminOp(func() (any, error) { return a.listUsers() })
}

var reEmailSplit = regexp.MustCompile(`[\s,;]+`)

func (a *App) AddUsers(emails string) (any, error) {
	return a.adminOp(func() (any, error) {
		var added []string
		_, ru, err := a.mutate(false, false, func(reg *Registry) (string, error) {
			var err error
			added, err = addEmails(reg, reEmailSplit.Split(emails, -1))
			return "", err
		})
		if err != nil {
			return nil, err
		}
		if len(added) > 0 {
			a.log.Log("Email didaftarkan: %s.", strings.Join(added, ", "))
		}
		return a.withList(ru, map[string]any{"added": added})
	})
}

func (a *App) withList(ru *remoteUsers, extra map[string]any) (any, error) {
	out, err := a.usersView(ru)
	if err != nil {
		return nil, err
	}
	for k, v := range extra {
		out[k] = v
	}
	return out, nil
}

func toDays(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case string:
		var d int
		fmt.Sscan(n, &d)
		return d
	}
	return 0
}

func (a *App) ApproveUser(code string, days any) (any, error) {
	return a.adminOp(func() (any, error) {
		req, err := parseRequest(code)
		if err != nil {
			return nil, err
		}
		d := toDays(days)
		ac, ru, err := a.mutate(true, false, func(reg *Registry) (string, error) { return approve(reg, req, d, a.cfg.VPS.Host) })
		if err != nil {
			return nil, err
		}
		a.log.Log("Akses disetujui: %s, %d hari (kunci %s).", req.Email, d, req.Fp)
		return a.withList(ru, map[string]any{"email": req.Email, "accessCode": ac})
	})
}

func (a *App) RenewUser(email string, days any) (any, error) {
	return a.adminOp(func() (any, error) {
		e, d := normEmail(email), toDays(days)
		ac, ru, err := a.mutate(true, false, func(reg *Registry) (string, error) {
			u := reg.Users[e]
			if u == nil || u.Pub == "" {
				return "", errors.New("Pengguna ini belum pernah disetujui; minta kode permintaannya.")
			}
			return approve(reg, Request{u.Email, u.Pub, u.Fp}, d, a.cfg.VPS.Host)
		})
		if err != nil {
			return nil, err
		}
		a.log.Log("Akses diperpanjang: %s, %d hari.", email, d)
		return a.withList(ru, map[string]any{"email": e, "accessCode": ac})
	})
}

func (a *App) RevokeUser(email string) (any, error) {
	return a.adminOp(func() (any, error) {
		_, ru, err := a.mutate(false, true, func(reg *Registry) (string, error) { return "", revoke(reg, normEmail(email)) })
		if err != nil {
			return nil, err
		}
		a.log.Log("Akses dicabut: %s. Sesi VPN yang sedang jalan diputus; pengguna lain tersambung ulang otomatis.", email)
		return a.withList(ru, nil)
	})
}

func (a *App) RemoveUser(email string) (any, error) {
	return a.adminOp(func() (any, error) {
		_, ru, err := a.mutate(false, true, func(reg *Registry) (string, error) { removeUser(reg, normEmail(email)); return "", nil })
		if err != nil {
			return nil, err
		}
		a.log.Log("Pengguna dihapus dari daftar: %s.", email)
		return a.withList(ru, nil)
	})
}

// Admin menyetujui laptopnya sendiri dalam satu klik.
func (a *App) ApproveSelf(days any) (any, error) {
	return a.adminOp(func() (any, error) {
		st := a.acct()
		if st.RequestCode == "" {
			return nil, errors.New("Masuk dulu dengan email di halaman Akun.")
		}
		req, err := parseRequest(st.RequestCode)
		if err != nil {
			return nil, err
		}
		d := toDays(days)
		if !slices.Contains(validDays, d) {
			return nil, errors.New("Masa berlaku tidak valid.")
		}
		ac, _, err := a.mutate(true, false, func(reg *Registry) (string, error) {
			if _, err := addEmails(reg, []string{req.Email}); err != nil {
				return "", err
			}
			return approve(reg, req, d, a.cfg.VPS.Host)
		})
		if err != nil {
			return nil, err
		}
		if _, err := installAccess(ac, a.cfg.Account.Email); err != nil {
			return nil, err
		}
		a.log.Log("Akses laptop ini disetujui & dipasang: %s, %d hari.", req.Email, d)
		return a.acct(), nil
	})
}
