package main

// Pengguna mengikuti domain VPS yang diganti admin, tanpa kode akses baru.
//
// Alamat VPS pengguna berasal dari kode akses (akses.json). Setup VPS menulis domain
// terbaru ke banner sshd untuk user "tunnelku"; aplikasi membacanya setelah
// tersambung dan memakainya mulai sambungan berikutnya. Alamat lama disimpan sebagai
// cadangan (PrevHost) sampai alamat baru terbukti bisa dipakai.

import (
	"encoding/json"
	"os"
	"strings"
)

const hostBannerPrefix = "TUNNELKU-HOST:"

// parseHostBanner: ok=true kalau baris stderr ssh ini pengumuman domain. Domain yang
// tidak valid menghasilkan "" (diabaikan syncHost).
func parseHostBanner(line string) (host string, ok bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(line), hostBannerPrefix)
	if !ok {
		return "", false
	}
	h := strings.ToLower(strings.TrimSpace(rest))
	if !validDomain(h) {
		return "", true
	}
	return h, true
}

// syncHost dipanggil setelah SSH ke tg.Host terbukti jalan. announced = domain dari
// banner, "" kalau tidak ada (VPS belum disetup ulang).
func syncHost(tg Target, announced string, log *Logger) {
	if tg.Email == "" {
		return // akses root: alamatnya dari Pengaturan
	}
	i := readInfo(tg.Email)
	if i == nil {
		return
	}
	next := *i
	switch {
	case announced != "" && !strings.EqualFold(announced, tg.Host):
		if strings.EqualFold(announced, i.Host) {
			return // sudah tersimpan; sesi ini memakai alamat cadangan
		}
		next.Host, next.PrevHost = announced, tg.Host
	case strings.EqualFold(i.Host, tg.Host) && i.PrevHost != "":
		next.PrevHost = "" // alamat baru terbukti jalan
	default:
		return
	}
	b, _ := json.Marshal(next)
	if err := os.WriteFile(infoPath(tg.Email), b, 0o600); err != nil {
		log.Log("Gagal menyimpan alamat VPS baru: %v", err)
		return
	}
	if next.Host != i.Host {
		log.Log("Admin mengganti alamat VPS: %s -> %s. Dipakai mulai sambungan berikutnya.", tg.Host, next.Host)
	}
}
