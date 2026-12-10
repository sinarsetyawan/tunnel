package main

// Daftar pengguna VPN di VPS (/etc/tunnelku/users.json), dibaca & ditulis laptop
// admin lewat SSH.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

const regSep = "===TUNNELKU==="

type remoteUsers struct {
	reg      *Registry
	remoteCa string
	lastSeen map[string]string
}

func loadUsers(cfg *Config) (*remoteUsers, error) {
	d := remoteDir
	out, err := runRemote(cfg, fmt.Sprintf(`
set -u
if [ ! -f %[1]s/ca.pub ]; then echo "NO_SETUP"; exit 0; fi
cat %[1]s/users.json 2>/dev/null || echo '{}'
echo '%[2]s'
cat %[1]s/ca.pub
echo '%[2]s'
# Riwayat login: journalctl 30 hari bisa makan puluhan detik di VPS yang ramai
# percobaan login. Hanya pembacaan pertama yang memindai 30 hari; sesudahnya cuma
# entri baru sejak posisi terakhir (--cursor-file), dikumpulkan di lastseen.log.
LS=%[1]s/lastseen.log; CUR=%[1]s/journal.cursor
if [ -s "$CUR" ]; then SINCE=""; else SINCE="--since=-30days"; fi
journalctl -t sshd -t sshd-session $SINCE --cursor-file="$CUR" --no-pager -o short-unix 2>/dev/null \
  | grep -F "Accepted publickey for %[3]s " >> "$LS" || true
if [ -f "$LS" ]; then tail -n 5000 "$LS" > "$LS.new" && mv "$LS.new" "$LS"; cat "$LS"; fi
`, d, regSep, AccessUser))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(out) == "NO_SETUP" {
		return nil, fmt.Errorf(`Akses per pengguna belum disiapkan di VPS. Jalankan "Setup VPS otomatis" di Pengaturan dulu.`)
	}
	parts := strings.Split(out, regSep+"\n")
	for len(parts) < 3 {
		parts = append(parts, "")
	}
	reg, err := parseRegistry([]byte(parts[0]))
	if err != nil {
		return nil, fmt.Errorf("Berkas %s/users.json di VPS rusak.", d)
	}
	return &remoteUsers{reg: reg, remoteCa: keyBody(parts[1]), lastSeen: parseLastSeen(parts[2])}, nil
}

// Simpan daftar + buat ulang KRL. kick=true memutus semua sesi VPN yang sedang jalan.
func saveUsers(cfg *Config, reg *Registry, kick bool) error {
	b, _ := json.MarshalIndent(reg, "", "  ")
	users := base64.StdEncoding.EncodeToString(b)
	spec := base64.StdEncoding.EncodeToString([]byte(krlSpec(reg)))
	kickCmd := ""
	if kick {
		kickCmd = fmt.Sprintf("pkill -KILL -u %s 2>/dev/null || true", AccessUser)
	}
	_, err := runRemote(cfg, fmt.Sprintf(`
set -euo pipefail
umask 077
[ -f %[1]s/ca.pub ] || { echo "Akses per pengguna belum disiapkan di VPS." >&2; exit 3; }
echo '%[2]s' | base64 -d > %[1]s/users.json.new
mv %[1]s/users.json.new %[1]s/users.json
echo '%[3]s' | base64 -d > %[1]s/revoked.spec
if [ -s %[1]s/revoked.spec ]; then
  ssh-keygen -q -k -f %[1]s/revoked.krl.new -s %[1]s/ca.pub %[1]s/revoked.spec
else
  : > %[1]s/revoked.krl.new
fi
chmod 644 %[1]s/revoked.krl.new
mv %[1]s/revoked.krl.new %[1]s/revoked.krl
%[4]s
echo OK
`, remoteDir, users, spec, kickCmd))
	return err
}
